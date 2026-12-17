package clients

import (
	"context"
	"errors"
	"github.com/harbor-auth/harbor/internal/oidc"
	"github.com/harbor-auth/harbor/internal/region"
	"time"

	"github.com/google/uuid"
	"github.com/harbor-auth/harbor/internal/crypto"
	"github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/recoverymail"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DBIdentifierStore struct {
	pool              *pgxpool.Pool
	q                 *db.Queries
	keys              crypto.KeyProvider
	cipher            crypto.Decryptor
	recoveryLookupKey []byte
}

func (s *DBIdentifierStore) WithRecoveryLookupKey(key []byte) *DBIdentifierStore {
	if len(key) == 32 {
		s.recoveryLookupKey = append([]byte(nil), key...)
	}
	return s
}

// EnsurePrimaryRecoveryContact materializes the recovery-only address from
// Harbor's already verified signup identifier. It never accepts a caller
// supplied address and fails closed if the signup identifier is unavailable.
func (s *DBIdentifierStore) EnsurePrimaryRecoveryContact(ctx context.Context, userID, homeRegion string) error {
	if len(s.recoveryLookupKey) != 32 {
		return errors.New("clients: recovery contact encryption is unavailable")
	}
	id, err := uuid.Parse(userID)
	if err != nil {
		return err
	}
	uid := pgtype.UUID{Bytes: id, Valid: true}
	user, err := s.q.GetUser(ctx, uid)
	if err != nil || user.Region != homeRegion || user.Status != "active" {
		return errors.New("clients: verified primary contact unavailable")
	}
	entries, err := s.q.ListAccountIdentifiers(ctx, uid)
	if err != nil {
		return err
	}
	var hash []byte
	for _, entry := range entries {
		if entry.Kind == "email" && entry.Region == homeRegion && entry.VerifiedAt.Valid {
			hash = entry.LookupHash
			break
		}
	}
	if len(hash) == 0 {
		return errors.New("clients: verified primary contact unavailable")
	}
	label, err := s.AccountLabel(ctx, userID)
	if err != nil || label == "" {
		return errors.New("clients: verified primary contact unavailable")
	}
	address, err := recoverymail.Encrypt(s.recoveryLookupKey, homeRegion, recoverymail.Payload{To: label, Subject: "Harbor recovery contact", Body: "Encrypted verified signup contact."})
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() //nolint:errcheck // best-effort rollback after commit.
	q := db.New(tx)
	if err = q.EnsureAccountSecurityState(ctx, db.EnsureAccountSecurityStateParams{UserID: uid, Region: homeRegion}); err != nil {
		return err
	}
	contacts, err := q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: uid, Region: homeRegion})
	if err != nil {
		return err
	}
	for _, contact := range contacts {
		if contact.Role == "primary" {
			return tx.Commit(ctx)
		}
	}
	if _, err = q.CreateRecoveryContact(ctx, db.CreateRecoveryContactParams{ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, UserID: uid, Region: homeRegion, AddressHash: hash, AddressEncrypted: address, VerifiedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}, Role: "primary"}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func NewDBIdentifierStore(pool *pgxpool.Pool, keys crypto.KeyProvider, cipher crypto.Decryptor) *DBIdentifierStore {
	return &DBIdentifierStore{pool: pool, q: db.New(pool), keys: keys, cipher: cipher}
}

func (s *DBIdentifierStore) PersistIdentifiedUser(ctx context.Context, user identity.UserRecord, identifier identity.IdentifierRecord) (resultErr error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	q := db.New(tx)
	// Lock existing accounts before considering cleanup. Credential activation
	// also updates the user row, serializing cleanup against first registration.
	old, err := q.FindAccountIdentifier(ctx, db.FindAccountIdentifierParams{Region: user.Region, Kind: identifier.Kind, LookupHash: identifier.LookupHash})
	if err == nil {
		n, err := q.DeleteExpiredPendingSignup(ctx, old.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return identity.ErrIdentifierExists
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err := NewDBUserPersister(q).PersistUser(ctx, user); err != nil {
		return err
	}
	id := uuid.MustParse(user.ID)
	err = q.CreateAccountIdentifier(ctx, db.CreateAccountIdentifierParams{
		UserID: pgtype.UUID{Bytes: id, Valid: true}, Region: user.Region, Kind: identifier.Kind,
		LookupHash: identifier.LookupHash, EncryptedValue: identifier.EncryptedValue,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return identity.ErrIdentifierExists
	}
	if err != nil {
		return err
	}
	if identifier.Kind == "email" {
		if err := q.EnsureAccountSecurityState(ctx, db.EnsureAccountSecurityStateParams{UserID: pgtype.UUID{Bytes: id, Valid: true}, Region: user.Region}); err != nil {
			return err
		}
		recoveryAddress := identifier.EncryptedValue
		if len(s.recoveryLookupKey) == 32 {
			recoveryAddress, err = recoverymail.Encrypt(s.recoveryLookupKey, user.Region, recoverymail.Payload{To: identifier.VerifiedValue, Subject: "Harbor recovery contact", Body: "Encrypted verified signup contact."})
			if err != nil {
				return err
			}
		}
		if _, err := q.CreateRecoveryContact(ctx, db.CreateRecoveryContactParams{
			ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, UserID: pgtype.UUID{Bytes: id, Valid: true}, Region: user.Region,
			AddressHash: identifier.LookupHash, AddressEncrypted: recoveryAddress, VerifiedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}, Role: "primary",
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// AccountLabel decrypts the verified email only for Harbor's credential UI.
// Empty means a federated account with no email; errors fail closed.
func (s *DBIdentifierStore) AccountLabel(ctx context.Context, userID string) (string, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return "", err
	}
	uid := pgtype.UUID{Bytes: id, Valid: true}
	entries, err := s.q.ListAccountIdentifiers(ctx, uid)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.Kind != "email" {
			continue
		}
		user, err := s.q.GetUser(ctx, uid)
		if err != nil {
			return "", err
		}
		dek, err := s.keys.UnwrapDEK(ctx, user.Region, user.DekWrapped)
		if err != nil {
			return "", err
		}
		value, err := s.cipher.Decrypt(dek, entry.EncryptedValue, identity.IdentifierAAD(userID, entry.Kind))
		return string(value), err
	}
	return "", nil
}

// UserInfo reads the existing verified identifier; it never invents a relay
// address or makes an unverified address eligible for account linking.
func (s *DBIdentifierStore) UserInfo(ctx context.Context, userID, homeRegion string, shareEmail bool) (oidc.UserInfoClaims, error) {
	if err := region.AssertRegion(ctx, region.Region(homeRegion)); err != nil {
		return oidc.UserInfoClaims{}, oidc.ErrUserInfoUnavailable
	}
	uid, err := parseUUID(userID)
	if err != nil {
		return oidc.UserInfoClaims{}, oidc.ErrUserInfoUnavailable
	}
	user, err := s.q.GetUser(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.UserInfoClaims{}, oidc.ErrUserInfoUnavailable
	}
	if err != nil {
		return oidc.UserInfoClaims{}, err
	}
	if user.Status != "active" || user.Region != homeRegion {
		return oidc.UserInfoClaims{}, oidc.ErrUserInfoUnavailable
	}
	if !shareEmail {
		return oidc.UserInfoClaims{}, nil
	}
	entries, err := s.q.ListAccountIdentifiers(ctx, uid)
	if err != nil {
		return oidc.UserInfoClaims{}, err
	}
	for _, entry := range entries {
		if entry.Kind != "email" || !entry.VerifiedAt.Valid || entry.Region != homeRegion {
			continue
		}
		dek, err := s.keys.UnwrapDEK(ctx, homeRegion, user.DekWrapped)
		if err != nil {
			return oidc.UserInfoClaims{}, err
		}
		defer clear(dek[:])
		value, err := s.cipher.Decrypt(dek, entry.EncryptedValue, identity.IdentifierAAD(userID, "email"))
		if err != nil {
			return oidc.UserInfoClaims{}, err
		}
		defer clear(value)
		return oidc.UserInfoClaims{Email: string(value), EmailVerified: true}, nil
	}
	// Older/federated accounts may not have a verified email. OIDC permits
	// unavailable optional claims to be omitted; never return email_verified alone.
	return oidc.UserInfoClaims{}, nil
}
