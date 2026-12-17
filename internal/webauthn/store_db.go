package webauthn

import (
	"context"
	"errors"
	"fmt"
	"github.com/go-webauthn/webauthn/protocol"

	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	db "github.com/harbor-auth/harbor/internal/gen/db"
)

// dbStoreQuerier is a narrow interface over the sqlc Querier covering only the
// methods DBStore uses. Accepting an interface (not *db.Queries) lets tests
// inject a fake without a real Postgres connection.
type dbStoreQuerier interface {
	GetUser(ctx context.Context, id pgtype.UUID) (db.User, error)
	ListCredentialsByUser(ctx context.Context, userID pgtype.UUID) ([]db.Credential, error)
	CreateCredential(ctx context.Context, arg db.CreateCredentialParams) (db.Credential, error)
	GetCredentialByWebAuthnCredID(ctx context.Context, webauthnCredID []byte) (db.Credential, error)
	UpdateCredentialSignCount(ctx context.Context, arg db.UpdateCredentialSignCountParams) (int64, error)
	SetRecoveryComplete(ctx context.Context, id pgtype.UUID) error
}

// txBeginner is satisfied by *pgxpool.Pool. It enables the atomic
// credential-create + user-activate path in AddCredentialAndActivateUser. A nil
// beginner disables the transaction (dev/test best-effort fallback).
type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// activationQuerier is the sqlc surface the atomic activation path writes
// through. Both the production *db.Queries and a per-transaction db.New(tx)
// satisfy it, so the same logic runs inside or outside a transaction.
type activationQuerier interface {
	CreateCredential(ctx context.Context, arg db.CreateCredentialParams) (db.Credential, error)
	SetUserStatus(ctx context.Context, arg db.SetUserStatusParams) error
}

// DBStore implements Store backed by the sqlc queries over Postgres. It is
// safe for concurrent use (all state is in the database).
type AccountLabelLoader interface {
	AccountLabel(context.Context, string) (string, error)
}

type DBStore struct {
	labels AccountLabelLoader
	q      dbStoreQuerier
	tx     txBeginner // nil → non-atomic best-effort fallback (dev/test without a pool)
}

// NewDBStore returns a DBStore backed by the given querier.
func NewDBStore(q dbStoreQuerier) *DBStore {
	return &DBStore{q: q}
}

// WithPool enables atomic first-passkey enrollment: AddCredentialAndActivateUser
// then runs the credential insert and the pending→active status flip inside a
// single transaction on the given pool (production wiring). Without a pool it
// falls back to a best-effort sequential path (dev/test). Returns s for chaining.
func (s *DBStore) WithPool(p txBeginner) *DBStore {
	s.tx = p
	return s
}

// GetUser implements Store: fetches the user row and all their passkeys, then
// assembles a webauthn.User ready for ceremony functions.
func (s *DBStore) GetUser(ctx context.Context, userID []byte) (User, error) {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return User{}, ErrUserNotFound
	}
	row, err := s.q.GetUser(ctx, uid)
	if err != nil {
		return User{}, ErrUserNotFound
	}
	creds, err := s.q.ListCredentialsByUser(ctx, uid)
	if err != nil {
		return User{}, fmt.Errorf("webauthn/store_db: list credentials: %w", err)
	}
	goCreds := make([]gowebauthn.Credential, 0, len(creds))
	legacy := make(map[string]bool)
	for _, c := range creds {
		goCreds = append(goCreds, rowToGoCredential(c))
		if c.WebauthnFlags == nil {
			legacy[string(c.WebauthnCredID)] = true
		}
	}
	// Labels are display-only; never interpret the opaque binary handle as text.
	label := "Harbor " + uuid.UUID(uid.Bytes).String()
	if s.labels != nil {
		email, err := s.labels.AccountLabel(ctx, uuid.UUID(uid.Bytes).String())
		if err != nil {
			return User{}, fmt.Errorf("webauthn: load account label: %w", err)
		}
		if email != "" {
			label = email
		}
	}
	user := NewUser(userID, label, label, goCreds).WithRecoveryRequired(row.RecoveryRequired)
	user.legacyCredentialFlags = legacy
	return user, nil

}

// AddCredential implements Store: persists a newly-registered passkey.
// The region is read from the user's own row to keep it consistent.
func (s *DBStore) AddCredential(ctx context.Context, userID []byte, cred gowebauthn.Credential) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	row, err := s.q.GetUser(ctx, uid)
	if err != nil {
		return ErrUserNotFound
	}
	_, err = s.q.CreateCredential(ctx, credentialParams(uid, row.Region, cred))
	return err
}

// AddCredentialAndActivateUser implements Store: it atomically persists the
// user's first passkey AND flips their status from "pending" to "active"
// (design decision 3, §11.1). When a pool is wired (WithPool) both writes run in
// a single transaction and roll back together on any failure, so enrollment can
// never leave a user "pending" with a credential, nor "active" with none.
func (s *DBStore) AddCredentialAndActivateUser(ctx context.Context, userID []byte, cred gowebauthn.Credential) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	row, err := s.q.GetUser(ctx, uid)
	if err != nil {
		return ErrUserNotFound
	}

	// No pool: best-effort sequential fallback (dev/test). When the querier can
	// also set status we still activate; otherwise we only add the credential.
	if s.tx == nil {
		if act, ok := s.q.(activationQuerier); ok {
			return createCredentialAndActivate(ctx, act, uid, row.Region, cred)
		}
		_, err = s.q.CreateCredential(ctx, credentialParams(uid, row.Region, cred))
		return err
	}

	txn, err := s.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("webauthn/store_db: begin activation tx: %w", err)
	}
	// Rollback is a no-op after Commit. WithoutCancel ensures the rollback still
	// runs if ctx was cancelled mid-flight, mirroring
	// clients.DBSessionStore.RotateSession.
	defer txn.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // best-effort rollback; no-op after commit.

	if err := createCredentialAndActivate(ctx, db.New(txn), uid, row.Region, cred); err != nil {
		return err
	}
	return txn.Commit(ctx)
}

// createCredentialAndActivate performs the two enrollment-completing writes
// against q: insert the passkey, then activate the user. Shared by the
// transactional and fallback paths so they cannot diverge.
func createCredentialAndActivate(ctx context.Context, q activationQuerier, uid pgtype.UUID, region string, cred gowebauthn.Credential) error {
	if _, err := q.CreateCredential(ctx, credentialParams(uid, region, cred)); err != nil {
		return fmt.Errorf("webauthn/store_db: create credential: %w", err)
	}
	if err := q.SetUserStatus(ctx, db.SetUserStatusParams{ID: uid, Status: "active"}); err != nil {
		return fmt.Errorf("webauthn/store_db: activate user: %w", err)
	}
	return nil
}

// credentialParams builds the sqlc params for inserting a passkey. The
// credential's own primary key is a fresh UUID; region is the user's own region.
func credentialParams(uid pgtype.UUID, region string, cred gowebauthn.Credential) db.CreateCredentialParams {
	flags := int16(cred.Flags.ProtocolValue())
	return db.CreateCredentialParams{
		ID:             pgtype.UUID{Bytes: uuid.New(), Valid: true},
		Region:         region,
		UserID:         uid,
		Type:           "passkey",
		WebauthnCredID: cred.ID,
		WebauthnPubkey: cred.PublicKey,
		WebauthnAaguid: cred.Authenticator.AAGUID,
		SignCount:      int64(cred.Authenticator.SignCount),
		WebauthnFlags:  &flags,
	}
}

// UpdateCredential implements Store: advances the signature counter for an
// existing passkey. Monotonicity is enforced: a non-increasing counter (except
// from 0) is a clone signal and is refused (docs/DESIGN.md §3.1).
func (s *DBStore) UpdateCredential(ctx context.Context, userID []byte, cred gowebauthn.Credential) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	row, err := s.q.GetCredentialByWebAuthnCredID(ctx, cred.ID)
	if err != nil {
		return ErrUserNotFound
	}
	// Cross-user guard: the credential must belong to the asserted user.
	if row.UserID.Bytes != uid.Bytes {
		return ErrUserNotFound
	}
	old := uint32(row.SignCount)
	newCount := cred.Authenticator.SignCount
	// Counterless authenticators still need their signed backup state saved.
	if old != 0 && newCount <= old {
		return ErrSignCountRegression
	}
	rowsAffected, err := s.q.UpdateCredentialSignCount(ctx, db.UpdateCredentialSignCountParams{
		ID:            row.ID,
		SignCount:     int64(newCount),
		WebauthnFlags: int16(cred.Flags.ProtocolValue()),
	})
	if err != nil {
		return err
	}
	if rowsAffected != 1 {
		return ErrSignCountRegression
	}
	return nil
}

// SetRecoveryComplete implements Store: clears the user's recovery_required
// flag once a fresh passkey has been enrolled during recovery (REQ-005). It is
// a single UPDATE — the caller (Service.FinishRecoveryRegistration) guarantees
// it runs only after the new credential is persisted.
func (s *DBStore) SetRecoveryComplete(ctx context.Context, userID []byte) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	if _, err := s.q.GetUser(ctx, uid); err != nil {
		return ErrUserNotFound
	}
	return s.q.SetRecoveryComplete(ctx, uid)
}

// ReplaceCredentialsForRecovery performs the full credential replacement in a
// single database transaction. A transaction pool is mandatory: recovery must
// never append a key or clear the recovery fence if retirement/session fencing
// fails partway through.
func (s *DBStore) ReplaceCredentialsForRecovery(ctx context.Context, userID []byte, cred gowebauthn.Credential) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	if s.tx == nil {
		return errors.New("webauthn/store_db: recovery replacement requires a transaction pool")
	}
	user, err := s.q.GetUser(ctx, uid)
	if err != nil {
		return ErrUserNotFound
	}
	tx, err := s.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("webauthn/store_db: begin recovery replacement: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // rollback is a no-op after commit.

	// Lock account security state before inspecting credentials. Settings and
	// recovery changes use this row as their account-wide serialization point.
	var lockedUserID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT s.user_id FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region WHERE s.user_id=$1 AND s.region=$2 AND u.status='active' FOR UPDATE OF s,u`, uid, user.Region).Scan(&lockedUserID); err != nil {
		return fmt.Errorf("webauthn/store_db: lock recovery account: %w", err)
	}
	var requestID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT r.id FROM recovery_requests r JOIN account_security_state s ON s.user_id=r.user_id AND s.region=r.region WHERE r.user_id=$1 AND r.region=$2 AND r.state='verified' AND r.policy_version=s.policy_version AND r.expires_at>now() AND r.registration_expires_at>now() FOR UPDATE OF r`, uid, user.Region).Scan(&requestID); err != nil {
		return fmt.Errorf("webauthn/store_db: lock verified recovery request: %w", err)
	}
	var count int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE user_id=$1 AND region=$2 AND type='passkey'`, uid, user.Region).Scan(&count); err != nil {
		return fmt.Errorf("webauthn/store_db: check existing recovery credentials: %w", err)
	}
	if count == 0 {
		return ErrRecoveryRequiresExistingCredential
	}
	q := db.New(tx)
	params := credentialParams(uid, user.Region, cred)
	if _, err := q.CreateCredential(ctx, params); err != nil {
		return fmt.Errorf("webauthn/store_db: create replacement credential: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM credentials WHERE user_id=$1 AND region=$2 AND id<>$3`, uid, user.Region, params.ID); err != nil {
		return fmt.Errorf("webauthn/store_db: retire previous credentials: %w", err)
	}
	result, err := tx.Exec(ctx, `UPDATE account_security_state SET session_version=session_version+1, updated_at=now() WHERE user_id=$1 AND region=$2`, uid, user.Region)
	if err != nil {
		return fmt.Errorf("webauthn/store_db: advance recovery session version: %w", err)
	}
	if result.RowsAffected() != 1 {
		return errors.New("webauthn/store_db: recovery account state disappeared")
	}
	if err := q.SetRecoveryComplete(ctx, uid); err != nil {
		return fmt.Errorf("webauthn/store_db: clear recovery requirement: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE recovery_requests SET state='completed', completed_at=now() WHERE id=$1 AND user_id=$2 AND region=$3 AND state='verified'`, requestID, uid, user.Region); err != nil {
		return fmt.Errorf("webauthn/store_db: complete recovery request: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE recovery_requests SET state='canceled', canceled_at=now() WHERE user_id=$1 AND region=$2 AND id<>$3 AND state IN ('pending','verified')`, uid, user.Region, requestID); err != nil {
		return fmt.Errorf("webauthn/store_db: invalidate sibling recovery requests: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND region=$2 AND revoked_at IS NULL`, uid, user.Region); err != nil {
		return fmt.Errorf("webauthn/store_db: revoke refresh sessions: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO recovery_audit_events(id,user_id,region,request_id,event_type) VALUES($1,$2,$3,$4,'completed')`, pgtype.UUID{Bytes: uuid.New(), Valid: true}, uid, user.Region, requestID); err != nil {
		return fmt.Errorf("webauthn/store_db: record recovery completion: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("webauthn/store_db: commit recovery replacement: %w", err)
	}
	return nil
}

// ReplaceCredentialsForRecoveryRequest commits a single credential only while
// the same verified request, browser cookie hash, and registration ceremony
// remain live. Cancellation serializes on the request row, so it wins or loses
// atomically with this replacement.
func (s *DBStore) ReplaceCredentialsForRecoveryRequest(ctx context.Context, userID []byte, requestID, browserHash, sessionKey string, cred gowebauthn.Credential) error {
	uid, err := parseWebAuthnUserID(userID)
	if err != nil {
		return ErrUserNotFound
	}
	rid, err := uuid.Parse(requestID)
	if err != nil {
		return ErrUserNotFound
	}
	if s.tx == nil {
		return errors.New("webauthn/store_db: recovery replacement requires a transaction pool")
	}
	user, err := s.q.GetUser(ctx, uid)
	if err != nil {
		return ErrUserNotFound
	}
	tx, err := s.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("webauthn/store_db: begin recovery replacement: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // rollback is a no-op after commit.
	var locked pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT s.user_id FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region WHERE s.user_id=$1 AND s.region=$2 AND u.status='active' FOR UPDATE OF s,u`, uid, user.Region).Scan(&locked); err != nil {
		return fmt.Errorf("webauthn/store_db: lock recovery account: %w", err)
	}
	var boundID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT r.id FROM recovery_requests r JOIN account_security_state s ON s.user_id=r.user_id AND s.region=r.region WHERE r.id=$1 AND r.user_id=$2 AND r.region=$3 AND r.browser_cookie_hash=$4 AND r.registration_session_key=$5 AND r.state='verified' AND r.policy_version=s.policy_version AND r.expires_at>now() AND r.registration_expires_at>now() FOR UPDATE OF r`, pgtype.UUID{Bytes: rid, Valid: true}, uid, user.Region, []byte(browserHash), sessionKey).Scan(&boundID); err != nil {
		return fmt.Errorf("webauthn/store_db: lock browser-bound recovery request: %w", err)
	}
	var count int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE user_id=$1 AND region=$2 AND type='passkey'`, uid, user.Region).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return ErrRecoveryRequiresExistingCredential
	}
	q := db.New(tx)
	params := credentialParams(uid, user.Region, cred)
	if _, err := q.CreateCredential(ctx, params); err != nil {
		return fmt.Errorf("webauthn/store_db: create replacement credential: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM credentials WHERE user_id=$1 AND region=$2 AND id<>$3`, uid, user.Region, params.ID); err != nil {
		return fmt.Errorf("webauthn/store_db: retire previous credentials: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE account_security_state SET session_version=session_version+1, updated_at=now() WHERE user_id=$1 AND region=$2`, uid, user.Region); err != nil {
		return err
	}
	if err := q.SetRecoveryComplete(ctx, uid); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE recovery_requests SET state='completed', completed_at=now(), registration_session_key=NULL WHERE id=$1 AND user_id=$2 AND region=$3 AND state='verified'`, boundID, uid, user.Region); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE recovery_requests SET state='canceled', canceled_at=now() WHERE user_id=$1 AND region=$2 AND id<>$3 AND state IN ('pending','verified')`, uid, user.Region, boundID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND region=$2 AND revoked_at IS NULL`, uid, user.Region); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO recovery_audit_events(id,user_id,region,request_id,event_type) VALUES($1,$2,$3,$4,'completed')`, pgtype.UUID{Bytes: uuid.New(), Valid: true}, uid, user.Region, boundID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// rowToGoCredential maps a sqlc Credential row to a go-webauthn Credential.
func rowToGoCredential(row db.Credential) gowebauthn.Credential {
	c := gowebauthn.Credential{
		ID:        row.WebauthnCredID,
		PublicKey: row.WebauthnPubkey,
	}
	c.Authenticator.AAGUID = row.WebauthnAaguid
	c.Authenticator.SignCount = uint32(row.SignCount)
	if row.WebauthnFlags != nil {
		c.Flags = gowebauthn.NewCredentialFlags(protocol.AuthenticatorFlags(*row.WebauthnFlags))
	}
	return c
}

// parseWebAuthnUserID parses a WebAuthn user handle into a pgtype.UUID.
// This method has two callers that legitimately pass two different byte
// encodings of the same user ID:
//
//   - WebAuthn ceremonies (BeginRegistration/FinishRegistration/
//     AddCredentialAndActivateUser) and GetUser/AddCredential/UpdateCredential
//     in general all receive the raw 16-byte binary form of a user's UUID
//     (uuid.Parse(s); id[:]), as produced by mgmtapi.parseUUIDToBytes (POST
//     /enroll) and cmd/harbor-mgmt's recoveryUserHandle (POST
//     /recovery/complete) — this is the actual WebAuthn "user handle" on the
//     wire (github.com/go-webauthn/webauthn represents it as opaque bytes).
//   - cmd/harbor-mgmt's recoveryRequirementClearer.ClearRecoveryRequired (POST
//     /recovery/acknowledge) instead has only the canonical 36-character UUID
//     TEXT form in hand (the mgmtapi CallerSource surface deals in strings,
//     never raw WebAuthn handles) and passes it straight through to
//     SetRecoveryComplete.
//
// A raw UUID is always exactly 16 bytes, and no valid text encoding
// (canonical, hyphen-less, braced, or urn:uuid:) is ever 16 bytes long, so
// dispatching on length unambiguously distinguishes the two.
func parseWebAuthnUserID(userID []byte) (pgtype.UUID, error) {
	if len(userID) == 16 {
		id, err := uuid.FromBytes(userID)
		if err != nil {
			return pgtype.UUID{}, fmt.Errorf("webauthn/store_db: invalid user handle: %w", err)
		}
		return pgtype.UUID{Bytes: id, Valid: true}, nil
	}
	id, err := uuid.ParseBytes(userID)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("webauthn/store_db: invalid user handle: %w", err)
	}
	return pgtype.UUID{Bytes: id, Valid: true}, nil
}

// Compile-time assertion: DBStore implements Store.
var _ Store = (*DBStore)(nil)

func (s *DBStore) WithAccountLabels(labels AccountLabelLoader) *DBStore {
	s.labels = labels
	return s
}
