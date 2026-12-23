package clients

import (
	"context"
	"errors"
	"fmt"
	"time"

	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type accountSessionVersionQuerier interface {
	EnsureAccountSecurityState(context.Context, db.EnsureAccountSecurityStateParams) error
	GetAccountSessionVersion(context.Context, db.GetAccountSessionVersionParams) (int64, error)
	GetBrowserAccountSessionVersion(context.Context, db.GetBrowserAccountSessionVersionParams) (int64, error)
	BindAccountToken(context.Context, db.BindAccountTokenParams) (int64, error)
	GetCurrentAccountTokenBinding(context.Context, db.GetCurrentAccountTokenBindingParams) (db.GetCurrentAccountTokenBindingRow, error)
	GetBusinessRecoveryReady(context.Context, db.GetBusinessRecoveryReadyParams) (bool, error)
	RecordBusinessRecoveryEligibility(context.Context, db.RecordBusinessRecoveryEligibilityParams) (int64, error)
	RecordVersionedBusinessRecoveryDecision(context.Context, db.RecordVersionedBusinessRecoveryDecisionParams) (*bool, error)
	IsExpiredBusinessRecoveryApproval(context.Context, db.IsExpiredBusinessRecoveryApprovalParams) (bool, error)
}

// DBAccountSessionVersions reads the shared regional account version used to
// fence authorization codes and refresh sessions across Core replicas.
type DBAccountSessionVersions struct{ q accountSessionVersionQuerier }

func NewDBAccountSessionVersions(q accountSessionVersionQuerier) *DBAccountSessionVersions {
	return &DBAccountSessionVersions{q: q}
}

var _ oidc.AccountSessionVersionStore = (*DBAccountSessionVersions)(nil)
var _ oidc.AccountTokenBinder = (*DBAccountSessionVersions)(nil)
var _ oidc.AccountTokenVerifier = (*DBAccountSessionVersions)(nil)
var _ oidc.BusinessReadinessStore = (*DBAccountSessionVersions)(nil)
var _ interface {
	RecordBusinessEligibility(context.Context, string, string, string, bool) (bool, error)
} = (*DBAccountSessionVersions)(nil)

func (s *DBAccountSessionVersions) CurrentSessionVersion(ctx context.Context, userID, region string) (int64, error) {
	var id pgtype.UUID
	if err := id.Scan(userID); err != nil {
		return 0, fmt.Errorf("account session version: invalid user id: %w", err)
	}
	if err := s.q.EnsureAccountSecurityState(ctx, db.EnsureAccountSecurityStateParams{UserID: id, Region: region}); err != nil {
		return 0, fmt.Errorf("account session version: initialize regional state: %w", err)
	}
	v, err := s.q.GetAccountSessionVersion(ctx, db.GetAccountSessionVersionParams{UserID: id, Region: region})
	if err != nil {
		return 0, fmt.Errorf("account session version: read regional state: %w", err)
	}
	return v, nil
}

// BrowserSessionVersion reads the active account version. A supplied
// credential ID also proves that the passkey still belongs to the account.
func (s *DBAccountSessionVersions) BrowserSessionVersion(ctx context.Context, userID string, credentialID []byte) (int64, error) {
	var id pgtype.UUID
	if err := id.Scan(userID); err != nil {
		return 0, fmt.Errorf("browser session version: invalid user id: %w", err)
	}
	return s.q.GetBrowserAccountSessionVersion(ctx, db.GetBrowserAccountSessionVersionParams{
		UserID: id, CredentialID: credentialID,
	})
}

func (s *DBAccountSessionVersions) BindAccessToken(ctx context.Context, tokenID, userID, region, clientID string, version int64, expiresAt time.Time) error {
	var id pgtype.UUID
	if err := id.Scan(userID); err != nil {
		return fmt.Errorf("account token binding: invalid user id: %w", err)
	}
	var expiry pgtype.Timestamptz
	if err := expiry.Scan(expiresAt); err != nil {
		return fmt.Errorf("account token binding: invalid expiry: %w", err)
	}
	rows, err := s.q.BindAccountToken(ctx, db.BindAccountTokenParams{TokenID: tokenID, UserID: id, Region: region, ClientID: clientID, SessionVersion: version, ExpiresAt: expiry})
	if err != nil {
		return fmt.Errorf("account token binding: persist: %w", err)
	}
	if rows != 1 {
		return fmt.Errorf("account token binding: account version changed or account inactive")
	}
	return nil
}

func (s *DBAccountSessionVersions) IsAccountTokenCurrent(ctx context.Context, tokenID, userID, region, clientID string) (bool, error) {
	var id pgtype.UUID
	if err := id.Scan(userID); err != nil {
		return false, fmt.Errorf("account token binding: invalid user id: %w", err)
	}
	row, err := s.q.GetCurrentAccountTokenBinding(ctx, db.GetCurrentAccountTokenBindingParams{TokenID: tokenID, ClientID: clientID, Region: region})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("account token binding: verify: %w", err)
	}
	return row.UserID == id && row.SessionVersion > 0, nil
}

func (s *DBAccountSessionVersions) BusinessRecoveryReady(ctx context.Context, tokenID, clientID, region string) (bool, error) {
	return s.q.GetBusinessRecoveryReady(ctx, db.GetBusinessRecoveryReadyParams{TokenID: tokenID, ClientID: clientID, Region: region})
}

func (s *DBAccountSessionVersions) RecordBusinessEligibility(ctx context.Context, tokenID, clientID, region string, ownerEligible bool) (bool, error) {
	rows, err := s.q.RecordBusinessRecoveryEligibility(ctx, db.RecordBusinessRecoveryEligibilityParams{TokenID: tokenID, ClientID: clientID, Region: region, OwnerEligible: ownerEligible})
	if err != nil {
		return false, fmt.Errorf("business recovery eligibility: persist: %w", err)
	}
	return rows == 1, nil
}

func (s *DBAccountSessionVersions) RecordVersionedBusinessDecision(ctx context.Context, tokenID, clientID, region, operation string, ownerEligible bool, version int64) (bool, error) {
	versionValue := version
	accepted, err := s.q.RecordVersionedBusinessRecoveryDecision(ctx, db.RecordVersionedBusinessRecoveryDecisionParams{
		TokenID: tokenID, ClientID: clientID, Region: region, Operation: operation,
		OwnerEligible: ownerEligible, DecisionVersion: &versionValue,
	})
	if err != nil {
		return false, fmt.Errorf("business recovery decision: persist: %w", err)
	}
	return accepted != nil && *accepted, nil
}

// BusinessApprovalExpired reports whether a previously recorded owner approval
// is no longer usable because its token binding or account session is stale.
func (s *DBAccountSessionVersions) BusinessApprovalExpired(ctx context.Context, tokenID, clientID, region string) (bool, error) {
	return s.q.IsExpiredBusinessRecoveryApproval(ctx, db.IsExpiredBusinessRecoveryApprovalParams{TokenID: tokenID, ClientID: clientID, Region: region})
}
