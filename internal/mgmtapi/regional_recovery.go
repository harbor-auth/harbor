package mgmtapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/go-webauthn/webauthn/protocol"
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
	pool                  *pgxpool.Pool
	region                string
	lookupKey             []byte
	totpProofs            RecoveryTOTPProofVerifier
	cancelURL             string
	registration          RecoveryRegistrationService
	replacer              RecoveryCredentialReplacer
	settingsPasskeys      RecoverySettingsPasskeys
	primaryContactEnsurer RecoveryPrimaryContactEnsurer
}

// RecoveryTOTPProofVerifier validates an enrolled recovery TOTP without
// consuming its time step. The protocol inserts the accepted step in the same
// transaction that consumes every other proof.
type RecoveryTOTPProofVerifier interface {
	VerifyRecoveryTOTP(context.Context, string, string) (factorID string, timeStep int64, err error)
}

type RecoveryRegistrationService interface {
	BeginRecoveryRegistration(context.Context, []byte) (*protocol.CredentialCreation, string, error)
	VerifyRecoveryRegistration(context.Context, []byte, string, io.Reader) (*gowebauthn.Credential, error)
}
type RecoveryCredentialReplacer interface {
	ReplaceCredentialsForRecoveryRequest(context.Context, []byte, string, string, string, gowebauthn.Credential) error
}

type RecoverySettingsPasskeys interface {
	BeginLogin(context.Context, []byte) (*protocol.CredentialAssertion, string, error)
	FinishLogin(context.Context, []byte, string, io.Reader) (*gowebauthn.Credential, bool, error)
}

type RecoveryPrimaryContactEnsurer interface {
	EnsurePrimaryRecoveryContact(context.Context, string, string) error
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

func (p *RegionalRecoveryProtocol) WithOwnerSettingsPasskeys(passkeys RecoverySettingsPasskeys) *RegionalRecoveryProtocol {
	p.settingsPasskeys = passkeys
	return p
}

func (p *RegionalRecoveryProtocol) WithPrimaryContactEnsurer(ensurer RecoveryPrimaryContactEnsurer) *RegionalRecoveryProtocol {
	p.primaryContactEnsurer = ensurer
	return p
}

func (p *RegionalRecoveryProtocol) WithRecoveryCancellationURL(cancelURL string) *RegionalRecoveryProtocol {
	p.cancelURL = strings.TrimSpace(cancelURL)
	return p
}

func (p *RegionalRecoveryProtocol) WithRecoveryRegistration(service RecoveryRegistrationService, replacer RecoveryCredentialReplacer) *RegionalRecoveryProtocol {
	p.registration, p.replacer = service, replacer
	return p
}

var _ RecoveryProtocol = (*RegionalRecoveryProtocol)(nil)

func (p *RegionalRecoveryProtocol) Start(ctx context.Context, region, browserHash, accountEmail, recoveryEmail, requestedMode string) error {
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
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // rollback is a no-op after commit.
	q := db.New(tx)
	user, err := q.FindAccountIdentifier(ctx, db.FindAccountIdentifierParams{Region: region, Kind: "email", LookupHash: accountHash})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && user.Status != "active" {
		return nil
	}
	if err != nil {
		return err
	}
	uid := pgtype.UUID{Bytes: user.ID.Bytes, Valid: true}
	if _, err := q.LockRecoveryAccount(ctx, db.LockRecoveryAccountParams{UserID: uid, Region: region}); err != nil {
		return nil
	}
	state, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: region})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && state.RecoveryPolicy == "" {
		return nil
	}
	if err != nil {
		return err
	}
	mode := "delayed_email"
	switch {
	case state.RecoveryPolicy == "protected" && requestedMode == "immediate_local":
		mode = "immediate_local"
	case state.RecoveryPolicy == "protected":
		mode = "immediate_mixed"
	case state.RecoveryPolicy == "business_two_email" && (requestedMode == "immediate_mixed" || requestedMode == "immediate_local"):
		mode = requestedMode
	}
	contacts, err := q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: uid, Region: region})
	if err != nil {
		return err
	}
	var selected []db.RecoveryContact
	if state.RecoveryPolicy == "business_two_email" {
		if recoveryEmail != "" && hmac.Equal(accountHash, selectedHash) {
			return nil
		}
		for _, contact := range contacts {
			if contact.Role == "primary" && hmac.Equal(contact.AddressHash, accountHash) {
				selected = append(selected, contact)
				continue
			}
			if contact.Role == "backup" && (recoveryEmail == "" || hmac.Equal(contact.AddressHash, selectedHash)) {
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
	alertContacts := contacts
	requestID := uuid.New()
	var expires pgtype.Timestamptz
	if err := expires.Scan(time.Now().UTC().Add(recoveryRequestTTL)); err != nil {
		return err
	}
	_, err = q.CreateRecoveryRequest(ctx, db.CreateRecoveryRequestParams{
		ID: pgtype.UUID{Bytes: requestID, Valid: true}, BrowserCookieHash: []byte(browserHash),
		ExpiresAt: expires, UserID: uid, Region: region, DeliveryMode: mode,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, contact := range alertContacts {
		codeRequired := mode == "immediate_mixed" && hmac.Equal(contact.AddressHash, selectedHash) || mode == "delayed_email" && state.RecoveryPolicy != "business_two_email" && hmac.Equal(contact.AddressHash, selectedHash)
		if mode == "delayed_email" && state.RecoveryPolicy == "business_two_email" {
			codeRequired = true
		}
		rows, err := q.AddRecoveryRequestContact(ctx, db.AddRecoveryRequestContactParams{
			CodeRequired: codeRequired, RequestID: pgtype.UUID{Bytes: requestID, Valid: true}, ContactID: contact.ID, Region: region,
		})
		if err != nil {
			return err
		}
		if rows != 1 {
			return errRecoveryOperationUnavailable
		}
		address := ""
		switch {
		case hmac.Equal(contact.AddressHash, accountHash):
			address = accountEmail
		case recoveryEmail != "" && hmac.Equal(contact.AddressHash, selectedHash):
			address = selectedEmail
		default:
			addressPayload, err := recoverymail.Decrypt(p.lookupKey, region, contact.AddressEncrypted)
			if err != nil || addressPayload.To == "" {
				return errRecoveryOperationUnavailable
			}
			address = addressPayload.To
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
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // rollback is a no-op after commit.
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
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // rollback is a no-op after commit.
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
	if request.DeliveryMode == "delayed_email" {
		latestAlert := time.Time{}
		for _, contact := range contacts {
			if !contact.CodeRequired {
				continue
			}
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

func (p *RegionalRecoveryProtocol) BeginReplacement(ctx context.Context, region, browserHash string) (json.RawMessage, error) {
	if region != p.region || browserHash == "" || p.registration == nil {
		return nil, errRecoveryOperationUnavailable
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // rollback is a no-op after commit.
	var id, userID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT s.user_id FROM account_security_state s JOIN recovery_requests r ON r.user_id=s.user_id AND r.region=s.region JOIN users u ON u.id=s.user_id AND u.region=s.region WHERE r.region=$1 AND r.browser_cookie_hash=$2 AND r.state='verified' AND r.policy_version=s.policy_version AND r.expires_at>now() AND r.registration_expires_at>now() AND u.status='active' FOR UPDATE OF s,u`, region, []byte(browserHash)).Scan(&userID); err != nil {
		return nil, errRecoveryOperationUnavailable
	}
	if err := tx.QueryRow(ctx, `SELECT r.id FROM recovery_requests r WHERE r.user_id=$1 AND r.region=$2 AND r.browser_cookie_hash=$3 AND r.state='verified' AND r.expires_at>now() AND r.registration_expires_at>now() FOR UPDATE`, userID, region, []byte(browserHash)).Scan(&id); err != nil {
		return nil, errRecoveryOperationUnavailable
	}
	options, sessionKey, err := p.registration.BeginRecoveryRegistration(ctx, userID.Bytes[:])
	if err != nil {
		return nil, errRecoveryOperationUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE recovery_requests SET registration_session_key=$1 WHERE id=$2 AND state='verified'`, sessionKey, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return json.Marshal(options)
}

func (p *RegionalRecoveryProtocol) FinishReplacement(ctx context.Context, region, browserHash string, body []byte) error {
	if region != p.region || browserHash == "" || p.registration == nil || p.replacer == nil || len(body) == 0 {
		return errRecoveryOperationUnavailable
	}
	var id, userID pgtype.UUID
	var sessionKey string
	err := p.pool.QueryRow(ctx, `SELECT r.id,r.user_id,r.registration_session_key FROM recovery_requests r JOIN account_security_state s ON s.user_id=r.user_id AND s.region=r.region JOIN users u ON u.id=r.user_id AND u.region=r.region WHERE r.region=$1 AND r.browser_cookie_hash=$2 AND r.state='verified' AND r.policy_version=s.policy_version AND r.expires_at>now() AND r.registration_expires_at>now() AND r.registration_session_key IS NOT NULL AND u.status='active'`, region, []byte(browserHash)).Scan(&id, &userID, &sessionKey)
	if err != nil {
		return errRecoveryOperationUnavailable
	}
	credential, err := p.registration.VerifyRecoveryRegistration(ctx, userID.Bytes[:], sessionKey, bytes.NewReader(body))
	if err != nil {
		return errRecoveryOperationUnavailable
	}
	if err := p.replacer.ReplaceCredentialsForRecoveryRequest(ctx, userID.Bytes[:], uuid.UUID(id.Bytes).String(), browserHash, sessionKey, *credential); err != nil {
		return errRecoveryOperationUnavailable
	}
	return nil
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
		if len(proofs) == 2 && proofs[0].Method == "email" && proofs[1].Method == "email" {
			return proofs[0].Code != "" && proofs[1].Code != "" && proofs[0].Code != proofs[1].Code
		}
	}
	if policy != "protected" && policy != "business_two_email" || len(proofs) != 2 {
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
