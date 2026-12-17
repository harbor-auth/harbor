package mgmtapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/signup"
)

var errRecoveryOperationUnavailable = errors.New("mgmtapi: regional recovery operation unavailable")

// RegionalRecoveryProtocol persists browser recovery state in the account's
// home-region database. The lookup key is the same stable key used by signup
// to resolve a verified email identifier.
type RegionalRecoveryProtocol struct {
	pool      *pgxpool.Pool
	region    string
	lookupKey []byte
}

func NewRegionalRecoveryProtocol(pool *pgxpool.Pool, region string, lookupKey []byte) (*RegionalRecoveryProtocol, error) {
	if pool == nil || region == "" || len(lookupKey) != 32 {
		return nil, errors.New("mgmtapi: regional recovery requires database, region, and 32-byte lookup key")
	}
	return &RegionalRecoveryProtocol{pool: pool, region: region, lookupKey: append([]byte(nil), lookupKey...)}, nil
}

var _ RecoveryProtocol = (*RegionalRecoveryProtocol)(nil)

func (p *RegionalRecoveryProtocol) Start(ctx context.Context, region, browserHash, accountEmail, recoveryEmail string) error {
	if region != p.region || browserHash == "" {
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
	for _, contact := range contacts {
		if hmac.Equal(contact.AddressHash, selectedHash) {
			selected = append(selected, contact)
		}
	}
	if len(selected) == 0 {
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
	for _, contact := range selected {
		rows, err := q.AddRecoveryRequestContact(ctx, db.AddRecoveryRequestContactParams{
			RequestID: pgtype.UUID{Bytes: requestID, Valid: true}, ContactID: contact.ID, Region: region,
		})
		if err != nil {
			return err
		}
		if rows != 1 {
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

func (p *RegionalRecoveryProtocol) ConfirmCancellation(context.Context, string, string) error {
	return errRecoveryOperationUnavailable
}

func (p *RegionalRecoveryProtocol) VerifyProofs(context.Context, string, string, RecoveryProofSubmission) error {
	return errRecoveryOperationUnavailable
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
