package mgmtapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/recoverymail"
	"github.com/harbor-auth/harbor/internal/signup"
)

var errRecoveryOperationUnavailable = errors.New("mgmtapi: regional recovery operation unavailable")

// RegionalRecoveryProtocol persists browser recovery state in the account's
// home-region database. The lookup key is the same stable key used by signup
// to resolve a verified email identifier.
type RegionalRecoveryProtocol struct {
	pool       *pgxpool.Pool
	region     string
	lookupKey  []byte
	totpProofs RecoveryTOTPProofVerifier
	cancelURL  string
}

// RecoveryTOTPProofVerifier validates an enrolled recovery TOTP without
// consuming its time step. The protocol inserts the accepted step in the same
// transaction that consumes every other proof.
type RecoveryTOTPProofVerifier interface {
	VerifyRecoveryTOTP(context.Context, string, string) (factorID string, timeStep int64, err error)
}

func NewRegionalRecoveryProtocol(pool *pgxpool.Pool, region string, lookupKey []byte) (*RegionalRecoveryProtocol, error) {
	if pool == nil || region == "" || len(lookupKey) != 32 {
		return nil, errors.New("mgmtapi: regional recovery requires database, region, and 32-byte lookup key")
	}
	return &RegionalRecoveryProtocol{pool: pool, region: region, lookupKey: append([]byte(nil), lookupKey...)}, nil
}

func (p *RegionalRecoveryProtocol) WithRecoveryTOTPProofVerifier(verifier RecoveryTOTPProofVerifier) *RegionalRecoveryProtocol {
	p.totpProofs = verifier
	return p
}

func (p *RegionalRecoveryProtocol) WithRecoveryCancellationURL(cancelURL string) *RegionalRecoveryProtocol {
	p.cancelURL = strings.TrimSpace(cancelURL)
	return p
}

var _ RecoveryProtocol = (*RegionalRecoveryProtocol)(nil)

func (p *RegionalRecoveryProtocol) Start(ctx context.Context, region, browserHash, accountEmail, recoveryEmail string) error {
	if region != p.region || browserHash == "" || p.cancelURL == "" {
		return errRecoveryOperationUnavailable
	}
	accountEmail, err := signup.NormalizeEmail(accountEmail)
	if err != nil {
		return nil // Keep malformed and unknown account requests indistinguishable.
	}
	selectedEmail := accountEmail
	if recoveryEmail != "" {
		selectedEmail, err = signup.NormalizeEmail(recoveryEmail)
		if err != nil {
			return nil
		}
	}
	accountHash := p.identifierHash(region, accountEmail)
	selectedHash := p.identifierHash(region, selectedEmail)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	user, err := q.FindAccountIdentifier(ctx, db.FindAccountIdentifierParams{Region: region, Kind: "email", LookupHash: accountHash})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && user.Status != "active" {
		return nil
	}
	if err != nil {
		return err
	}
	uid := pgtype.UUID{Bytes: user.ID.Bytes, Valid: true}
	state, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: region})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && state.RecoveryPolicy == "" {
		return nil
	}
	if err != nil {
		return err
	}
	contacts, err := q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: uid, Region: region})
	if err != nil {
		return err
	}
	var selected []db.RecoveryContact
	if state.RecoveryPolicy == "business_two_email" {
		if recoveryEmail == "" || hmac.Equal(accountHash, selectedHash) {
			return nil
		}
		for _, contact := range contacts {
			if hmac.Equal(contact.AddressHash, accountHash) || hmac.Equal(contact.AddressHash, selectedHash) {
				selected = append(selected, contact)
			}
		}
		if len(selected) != 2 {
			return nil
		}
	} else {
		for _, contact := range contacts {
			if hmac.Equal(contact.AddressHash, selectedHash) {
				selected = append(selected, contact)
			}
		}
	}
	if len(selected) == 0 {
		return nil
	}
	alertContacts := make([]db.RecoveryContact, 0, len(contacts))
	for _, contact := range contacts {
		if hmac.Equal(contact.AddressHash, accountHash) || hmac.Equal(contact.AddressHash, selectedHash) {
			alertContacts = append(alertContacts, contact)
		}
	}
	if len(alertContacts) != len(contacts) {
		return nil
	}
	requestID := uuid.New()
	var expires pgtype.Timestamptz
	if err := expires.Scan(time.Now().UTC().Add(recoveryRequestTTL)); err != nil {
		return err
	}
	_, err = q.CreateRecoveryRequest(ctx, db.CreateRecoveryRequestParams{
		ID: pgtype.UUID{Bytes: requestID, Valid: true}, BrowserCookieHash: []byte(browserHash),
		ExpiresAt: expires, UserID: uid, Region: region,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, contact := range alertContacts {
		codeRequired := state.RecoveryPolicy == "business_two_email" || hmac.Equal(contact.AddressHash, selectedHash)
		rows, err := q.AddRecoveryRequestContact(ctx, db.AddRecoveryRequestContactParams{
			CodeRequired: codeRequired, RequestID: pgtype.UUID{Bytes: requestID, Valid: true}, ContactID: contact.ID, Region: region,
		})
		if err != nil {
			return err
		}
		if rows != 1 {
			return errRecoveryOperationUnavailable
		}
		address := accountEmail
		if !hmac.Equal(contact.AddressHash, accountHash) {
			address = selectedEmail
		}
		token, err := recoverymail.GenerateToken()
		if err != nil {
			return err
		}
		rows, err = q.SetRecoveryCancellationToken(ctx, db.SetRecoveryCancellationTokenParams{
			TokenHash: recoverymail.TokenHash(token), RequestID: pgtype.UUID{Bytes: requestID, Valid: true},
			ContactID: contact.ID, Region: region,
		})
		if err != nil || rows != 1 {
			return errRecoveryOperationUnavailable
		}
		cancelLink, err := recoveryCancellationLink(p.cancelURL, token)
		if err != nil {
			return err
		}
		payload, err := recoverymail.Encrypt(p.lookupKey, region, recoverymail.Payload{
			To: address, Subject: "Harbor account recovery request",
			Body: "A request to replace a passkey on your Harbor account has started. If this was not you, cancel it before a replacement passkey is registered:\n\n" + cancelLink + "\n\nThis link only cancels this recovery request.",
		})
		if err != nil {
			return err
		}
		mailID := uuid.New()
		mailRows, err := q.QueueRecoveryMail(ctx, db.QueueRecoveryMailParams{
			ID: pgtype.UUID{Bytes: mailID, Valid: true}, RequestID: pgtype.UUID{Bytes: requestID, Valid: true},
			ContactID: contact.ID, MessageKind: "alert", IdempotencyKey: uuid.NewString(), Region: region,
		})
		if err != nil || mailRows != 1 {
			return errRecoveryOperationUnavailable
		}
		mailRows, err = q.SetRecoveryMailPayload(ctx, db.SetRecoveryMailPayloadParams{
			PayloadEncrypted: payload, ID: pgtype.UUID{Bytes: mailID, Valid: true}, Region: region,
		})
		if err != nil || mailRows != 1 {
			return errRecoveryOperationUnavailable
		}
	}
	return tx.Commit(ctx)
}

func (p *RegionalRecoveryProtocol) Status(ctx context.Context, region, browserHash string) (RecoveryPublicStatus, error) {
	status := RecoveryPublicStatus{State: "unavailable"}
	if region != p.region || browserHash == "" {
		return status, nil
	}
	row, err := db.New(p.pool).GetLatestRecoveryRequestForBrowser(ctx, db.GetLatestRecoveryRequestForBrowserParams{
		Region: region, BrowserCookieHash: []byte(browserHash),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return status, nil
	}
	if err != nil {
		return status, err
	}
	status.State = row.State
	if row.WaitUntil.Valid {
		waitUntil := row.WaitUntil.Time.UTC()
		status.WaitUntil = &waitUntil
	}
	return status, nil
}

func (p *RegionalRecoveryProtocol) ConfirmCancellation(ctx context.Context, region, token string) error {
	if region != p.region || token == "" {
		return errRecoveryOperationUnavailable
	}
	q := db.New(p.pool)
	requestRef, err := q.FindRecoveryRequestForCancellation(ctx, db.FindRecoveryRequestForCancellationParams{
		Region: region, TokenHash: recoverymail.TokenHash(token),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errRecoveryOperationUnavailable
	}
	if err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q = db.New(tx)
	if _, err := q.LockRecoveryAccount(ctx, db.LockRecoveryAccountParams{UserID: requestRef.UserID, Region: region}); err != nil {
		return errRecoveryOperationUnavailable
	}
	request, err := q.LockRecoveryRequest(ctx, db.LockRecoveryRequestParams{ID: requestRef.ID, Region: region})
	if err != nil || (request.State != "pending" && request.State != "verified") || !request.ExpiresAt.Valid || !request.ExpiresAt.Time.After(time.Now()) {
		return errRecoveryOperationUnavailable
	}
	rows, err := q.CancelRecoveryRequest(ctx, db.CancelRecoveryRequestParams{ID: request.ID, Region: region})
	if err != nil || rows != 1 {
		return errRecoveryOperationUnavailable
	}
	if err := q.RecordRecoveryAuditEvent(ctx, db.RecordRecoveryAuditEventParams{
		ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, RequestID: request.ID, Region: region, EventType: "canceled",
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *RegionalRecoveryProtocol) VerifyProofs(ctx context.Context, region, browserHash string, submission RecoveryProofSubmission) error {
	if region != p.region || browserHash == "" || len(submission.Proofs) == 0 || len(submission.Proofs) > 2 {
		return errRecoveryOperationUnavailable
	}
	q := db.New(p.pool)
	requestRef, err := q.FindRecoveryRequestForBrowser(ctx, db.FindRecoveryRequestForBrowserParams{
		Region: region, BrowserCookieHash: []byte(browserHash),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errRecoveryOperationUnavailable
	}
	if err != nil {
		return err
	}
	// This budget is deliberately committed separately so failed proof attempts
	// remain counted even when the proof transaction rolls back.
	var window pgtype.Timestamptz
	now := time.Now().UTC()
	if err := window.Scan(now.Truncate(time.Minute)); err != nil {
		return err
	}
	budgetSubject := p.budgetHash(region, requestRef.UserID)
	if _, err := q.TryConsumeRecoveryAttemptBudget(ctx, db.TryConsumeRecoveryAttemptBudgetParams{
		Region: region, SubjectHash: budgetSubject, WindowStartedAt: window, MaxAttempts: 8,
	}); errors.Is(err, pgx.ErrNoRows) {
		return errRecoveryOperationUnavailable
	} else if err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q = db.New(tx)
	state, err := q.LockRecoveryAccount(ctx, db.LockRecoveryAccountParams{UserID: requestRef.UserID, Region: region})
	if errors.Is(err, pgx.ErrNoRows) {
		return errRecoveryOperationUnavailable
	}
	if err != nil {
		return err
	}
	request, err := q.LockRecoveryRequest(ctx, db.LockRecoveryRequestParams{ID: requestRef.ID, Region: region})
	if errors.Is(err, pgx.ErrNoRows) {
		return errRecoveryOperationUnavailable
	}
	if err != nil {
		return err
	}
	if request.State != "pending" || !request.ExpiresAt.Valid || !request.ExpiresAt.Time.After(now) ||
		!hmac.Equal(request.BrowserCookieHash, []byte(browserHash)) || request.PolicyVersion != state.PolicyVersion {
		return errRecoveryOperationUnavailable
	}
	contacts, err := q.ListRecoveryRequestContacts(ctx, db.ListRecoveryRequestContactsParams{RequestID: request.ID, Region: region})
	if err != nil {
		return err
	}
	if len(contacts) == 0 || !proofPolicyAllows(state.RecoveryPolicy, submission.Proofs) {
		return errRecoveryOperationUnavailable
	}
	if state.RecoveryPolicy == "email" || state.RecoveryPolicy == "business_two_email" {
		latestAlert := time.Time{}
		for _, contact := range contacts {
			if !contact.AlertAcceptedAt.Valid {
				return errRecoveryOperationUnavailable
			}
			if contact.AlertAcceptedAt.Time.After(latestAlert) {
				latestAlert = contact.AlertAcceptedAt.Time
			}
		}
		if latestAlert.IsZero() || now.Before(latestAlert.Add(15*time.Minute)) {
			return errRecoveryOperationUnavailable
		}
	}
	usedContacts := make(map[string]bool)
	usedProofs := make(map[int]bool)
	for i, proof := range submission.Proofs {
		switch proof.Method {
		case "email":
			if err := p.consumeEmailProof(ctx, q, request, contacts, proof, usedContacts); err != nil {
				return errRecoveryOperationUnavailable
			}
			usedProofs[i] = true
		case "recovery_code":
			if err := consumeRecoveryCodeProof(ctx, q, request.UserID, proof.Code); err != nil {
				return errRecoveryOperationUnavailable
			}
			usedProofs[i] = true
		case "totp":
			if p.totpProofs == nil {
				return errRecoveryOperationUnavailable
			}
			factorID, step, err := p.totpProofs.VerifyRecoveryTOTP(ctx, uuid.UUID(request.UserID.Bytes).String(), proof.Code)
			if err != nil {
				return errRecoveryOperationUnavailable
			}
			factorUUID, err := uuid.Parse(factorID)
			if err != nil {
				return errRecoveryOperationUnavailable
			}
			rows, err := q.ConsumeRecoveryTOTPTimeStep(ctx, db.ConsumeRecoveryTOTPTimeStepParams{
				UserID: request.UserID, Region: region, FactorID: pgtype.UUID{Bytes: factorUUID, Valid: true}, TimeStep: step,
			})
			if err != nil || rows != 1 {
				return errRecoveryOperationUnavailable
			}
			usedProofs[i] = true
		default:
			return errRecoveryOperationUnavailable
		}
	}
	if len(usedProofs) != len(submission.Proofs) {
		return errRecoveryOperationUnavailable
	}
	registrationDeadline := now.Add(5 * time.Minute)
	var registrationExpiry pgtype.Timestamptz
	if err := registrationExpiry.Scan(registrationDeadline); err != nil {
		return err
	}
	rows, err := q.MarkRecoveryRequestVerified(ctx, db.MarkRecoveryRequestVerifiedParams{
		RegistrationExpiresAt: registrationExpiry, ID: request.ID, Region: region,
	})
	if err != nil || rows != 1 {
		return errRecoveryOperationUnavailable
	}
	if err := q.RecordRecoveryAuditEvent(ctx, db.RecordRecoveryAuditEventParams{
		ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, RequestID: request.ID, Region: region, EventType: "proof_verified",
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *RegionalRecoveryProtocol) BeginReplacement(context.Context, string, string) (json.RawMessage, error) {
	return nil, errRecoveryOperationUnavailable
}

func (p *RegionalRecoveryProtocol) FinishReplacement(context.Context, string, string, []byte) error {
	return errRecoveryOperationUnavailable
}

func (p *RegionalRecoveryProtocol) identifierHash(region, email string) []byte {
	h := hmac.New(sha256.New, p.lookupKey)
	_, _ = h.Write([]byte("harbor-signup-v1:identifier:" + region + ":email\x00" + email))
	return h.Sum(nil)
}

func recoveryCancellationLink(base, token string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("mgmtapi: recovery cancellation URL must be absolute HTTPS")
	}
	query := u.Query()
	query.Set("token", token)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func (p *RegionalRecoveryProtocol) budgetHash(region string, userID pgtype.UUID) []byte {
	h := hmac.New(sha256.New, p.lookupKey)
	_, _ = h.Write([]byte("harbor-recovery-budget-v1\x00" + region + "\x00" + uuid.UUID(userID.Bytes).String()))
	return h.Sum(nil)
}

func proofPolicyAllows(policy string, proofs []RecoveryProof) bool {
	if len(proofs) == 0 || len(proofs) > 2 {
		return false
	}
	if policy == "email" {
		return len(proofs) == 1 && proofs[0].Method == "email"
	}
	if policy == "business_two_email" {
		return len(proofs) == 2 && proofs[0].Method == "email" && proofs[1].Method == "email" &&
			proofs[0].Code != "" && proofs[1].Code != "" && proofs[0].Code != proofs[1].Code
	}
	if policy != "protected" || len(proofs) != 2 {
		return false
	}
	allowed := map[string]bool{"email": true, "totp": true, "recovery_code": true}
	return allowed[proofs[0].Method] && allowed[proofs[1].Method] && proofs[0].Method != proofs[1].Method
}

func (p *RegionalRecoveryProtocol) consumeEmailProof(ctx context.Context, q *db.Queries, request db.RecoveryRequest, contacts []db.ListRecoveryRequestContactsRow, proof RecoveryProof, used map[string]bool) error {
	if proof.Code == "" || strings.TrimSpace(proof.Code) != proof.Code {
		return errRecoveryOperationUnavailable
	}
	for _, contact := range contacts {
		contactID := uuid.UUID(contact.ContactID.Bytes).String()
		if used[contactID] {
			continue
		}
		verifier := p.emailCodeVerifier(request, contact.ContactID, proof.Code)
		rows, err := q.ConsumeRecoveryEmailCode(ctx, db.ConsumeRecoveryEmailCodeParams{
			RequestID: request.ID, ContactID: contact.ContactID, Region: request.Region, CodeVerifier: verifier,
		})
		if err != nil {
			return err
		}
		if rows == 1 {
			used[contactID] = true
			return nil
		}
	}
	return errRecoveryOperationUnavailable
}

func (p *RegionalRecoveryProtocol) emailCodeVerifier(request db.RecoveryRequest, contactID pgtype.UUID, code string) []byte {
	return recoverymail.CodeVerifier(p.lookupKey, request.Region, uuid.UUID(request.ID.Bytes).String(), uuid.UUID(contactID.Bytes).String(), request.PolicyVersion, code)
}

func consumeRecoveryCodeProof(ctx context.Context, q *db.Queries, userID pgtype.UUID, submitted string) error {
	codes, err := q.GetRecoveryCodesByUser(ctx, userID)
	if err != nil {
		return err
	}
	for _, code := range codes {
		if code.UsedAt.Valid || !identity.VerifyCode(submitted, code.CodeHash, code.Salt) {
			continue
		}
		_, err := q.ConsumeRecoveryCode(ctx, code.ID)
		return err
	}
	return errRecoveryOperationUnavailable
}
