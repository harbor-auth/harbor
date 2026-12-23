package bff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/harbor-auth/harbor/internal/oidc"
	"github.com/redis/go-redis/v9"
)

// Compile-time check that RedisBFFSessionStore implements BFFSessionStore.
var _ BFFSessionStore = (*RedisBFFSessionStore)(nil)

// RedisBFFSessionStore is a Redis-backed BFFSessionStore for multi-replica
// safety. It stores BFF session records with TTL-based expiry (5 min default)
// and JSON encoding (docs/plans/bff-session-middleware.md).
type RedisBFFSessionStore struct {
	client     *redis.Client
	sessionTTL time.Duration
	versions   AccountVersionReader
}

type AccountVersionReader func(ctx context.Context, userID string, credentialID []byte) (int64, error)

type passkeyAccountVersionKey struct{}

// WithAccountVersions fences authenticated browser sessions against account
// recovery and security changes.
func (s *RedisBFFSessionStore) WithAccountVersions(reader AccountVersionReader) *RedisBFFSessionStore {
	s.versions = reader
	return s
}

func (s *RedisBFFSessionStore) accountVersion(ctx context.Context, userID string) (string, error) {
	if s.versions == nil || userID == "" {
		return "", nil
	}
	if v, ok := ctx.Value(passkeyAccountVersionKey{}).(int64); ok {
		return strconv.FormatInt(v, 10), nil
	}
	v, err := s.versions(ctx, userID, nil)
	if err != nil {
		return "", fmt.Errorf("read browser session version: %w", err)
	}
	return strconv.FormatInt(v, 10), nil
}

// NewRedisBFFSessionStore creates a Redis-backed BFF session store.
// sessionTTL controls how long sessions live before expiring (typically 5 min).
func NewRedisBFFSessionStore(client *redis.Client, sessionTTL time.Duration) *RedisBFFSessionStore {
	return &RedisBFFSessionStore{
		client:     client,
		sessionTTL: sessionTTL,
	}
}

// sessionKey returns the Redis key for the BFF session data.
func sessionKey(requestID string) string {
	return "bff_session:" + requestID
}

// Create implements BFFSessionStore. It stores the session record with NX (only
// if not exists) and EX (expiration). Returns an error if a session with the
// same RequestID already exists.
func (s *RedisBFFSessionStore) Create(ctx context.Context, record BFFSessionRecord) error {
	version, err := s.accountVersion(ctx, record.UserID)
	if err != nil {
		return err
	}
	record.AccountVersion = version
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal bff session: %w", err)
	}

	// SET NX EX: set only if not exists, with expiration
	ok, err := s.client.SetNX(ctx, sessionKey(record.RequestID), data, s.sessionTTL).Result()
	if err != nil {
		return fmt.Errorf("redis SET NX: %w", err)
	}
	if !ok {
		return fmt.Errorf("bff: session already exists")
	}
	return nil
}

// Get implements BFFSessionStore. It retrieves the session record by RequestID.
// Returns ErrBFFSessionNotFound if no such session exists. Expiry is handled by
// Redis TTL, so ErrBFFSessionExpired is not returned (expired keys are absent).
func (s *RedisBFFSessionStore) Get(ctx context.Context, requestID string) (BFFSessionRecord, error) {
	data, err := s.client.Get(ctx, sessionKey(requestID)).Result()
	if errors.Is(err, redis.Nil) {
		return BFFSessionRecord{}, ErrBFFSessionNotFound
	}
	if err != nil {
		return BFFSessionRecord{}, fmt.Errorf("redis GET: %w", err)
	}

	var record BFFSessionRecord
	if err := json.Unmarshal([]byte(data), &record); err != nil {
		return BFFSessionRecord{}, fmt.Errorf("unmarshal bff session: %w", err)
	}

	// Double-check ExpiresAt in case the record was created with a shorter TTL
	// than the Redis key TTL (defensive; should not happen in normal operation).
	if time.Now().After(record.ExpiresAt) {
		// Delete the stale key (best-effort — the key expires via Redis TTL anyway).
		_ = s.client.Del(ctx, sessionKey(requestID)).Err() //nolint:errcheck // best-effort cleanup; key expires via Redis TTL anyway
		return BFFSessionRecord{}, ErrBFFSessionExpired
	}
	if s.versions != nil && record.UserID != "" {
		version, err := s.versions(ctx, record.UserID, nil)
		if err != nil {
			return BFFSessionRecord{}, fmt.Errorf("check browser session version: %w", err)
		}
		if record.AccountVersion != strconv.FormatInt(version, 10) {
			return BFFSessionRecord{}, ErrBFFSessionExpired
		}
	}

	return record, nil
}

// setUserScript is a Lua script for atomic get-modify-set of the UserID field.
// It returns:
//   - 0 if the session was not found
//   - 1 if the UserID was set successfully
//
// KEYS[1] = session key
// ARGV[1] = userID to set
// ARGV[2] = account version
var setUserScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
    return 0
end

local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then
    return 0
end
local record = cjson.decode(data)
if record.UserID ~= ARGV[1] then
    record.AccountVersion = ARGV[2]
end
record.UserID = ARGV[1]
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

// setUserWithRecoveryScript is a Lua script for atomic get-modify-set of
// UserID, RecoveryRequired, and SessionScope fields.
// It returns:
//   - 0 if the session was not found
//   - 1 if the fields were set successfully
//
// KEYS[1] = session key
// ARGV[1] = userID to set
// ARGV[2] = recoveryRequired ("true" or "false")
// ARGV[3] = sessionScope ("full" or "enrollment_only")
// ARGV[4] = account version
var setUserWithRecoveryScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
    return 0
end

local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then
    return 0
end
local record = cjson.decode(data)
if record.UserID ~= ARGV[1] then
    record.AccountVersion = ARGV[4]
end
record.UserID = ARGV[1]
record.RecoveryRequired = (ARGV[2] == "true")
record.SessionScope = ARGV[3]
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

// setAuthMethodScript is a Lua script for atomic get-modify-set of the
// AuthMethod field, preserving the remaining TTL.
// It returns:
//   - 0 if the session was not found
//   - 1 if the field was set successfully
//
// KEYS[1] = session key
// ARGV[1] = AuthMethod string value
var setAuthMethodScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
    return 0
end

local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then
    return 0
end
local record = cjson.decode(data)
record.AuthMethod = ARGV[1]
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

// setMFAVerifiedScript is a Lua script for atomic get-modify-set of the
// MFAVerifiedAt field, preserving the remaining TTL.
// It returns:
//   - 0 if the session was not found
//   - 1 if the field was set successfully
//
// KEYS[1] = session key
// ARGV[1] = MFAVerifiedAt as an RFC3339Nano timestamp string
var setMFAVerifiedScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
    return 0
end

local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then
    return 0
end
local record = cjson.decode(data)
record.MFAVerifiedAt = ARGV[1]
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

var recordTOTPStepUpScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then return 0 end
local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then return 0 end
local record = cjson.decode(data)
if record.UserID ~= ARGV[1] then return 0 end
record.MFAVerifiedAt = ARGV[2]
record.AuthMethod = ARGV[3]
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

var setConsentPendingScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then return 0 end
local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then return 0 end
local record = cjson.decode(data)
record.ConsentPending = true
redis.call('SET', KEYS[1], cjson.encode(record), 'EX', ttl)
return 1
`)

// SetUser implements BFFSessionStore. It atomically updates the UserID field of
// an existing session using a Lua script to preserve the remaining TTL.
func (s *RedisBFFSessionStore) SetUser(ctx context.Context, requestID string, userID string) error {
	version, err := s.accountVersion(ctx, userID)
	if err != nil {
		return err
	}
	result, err := setUserScript.Run(ctx, s.client,
		[]string{sessionKey(requestID)},
		userID,
		version,
	).Int()
	if err != nil {
		return fmt.Errorf("redis setuser script: %w", err)
	}

	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

// SetUserWithRecoveryStatus implements BFFSessionStore. It atomically updates
// the UserID, RecoveryRequired, and SessionScope fields using a Lua script.
func (s *RedisBFFSessionStore) SetUserWithRecoveryStatus(ctx context.Context, requestID, userID string, recoveryRequired bool) error {
	version, err := s.accountVersion(ctx, userID)
	if err != nil {
		return err
	}
	recoveryStr := "false"
	scope := string(SessionScopeFull)
	if recoveryRequired {
		recoveryStr = "true"
		scope = string(SessionScopeEnrollmentOnly)
	}

	result, err := setUserWithRecoveryScript.Run(ctx, s.client,
		[]string{sessionKey(requestID)},
		userID,
		recoveryStr,
		scope,
		version,
	).Int()
	if err != nil {
		return fmt.Errorf("redis setuser-recovery script: %w", err)
	}

	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

// SetMFAVerified implements BFFSessionStore. It atomically stamps the session
// with a step-up verification time using a Lua script to preserve the remaining
// TTL. The timestamp is stored in RFC3339Nano form so it round-trips through
// Go's time.Time JSON (un)marshaling.
func (s *RedisBFFSessionStore) SetMFAVerified(ctx context.Context, requestID string, verifiedAt time.Time) error {
	result, err := setMFAVerifiedScript.Run(ctx, s.client,
		[]string{sessionKey(requestID)},
		verifiedAt.UTC().Format(time.RFC3339Nano),
	).Int()
	if err != nil {
		return fmt.Errorf("redis setmfaverified script: %w", err)
	}

	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

// RecordTOTPStepUp performs the ownership check and both step-up mutations in
// one Redis script, preventing partial claims or cross-session stamping.
func (s *RedisBFFSessionStore) RecordTOTPStepUp(ctx context.Context, requestID, userID string, verifiedAt time.Time) error {
	result, err := recordTOTPStepUpScript.Run(ctx, s.client,
		[]string{sessionKey(requestID)}, userID,
		verifiedAt.UTC().Format(time.RFC3339Nano), string(oidc.AuthMethodTOTP)).Int()
	if err != nil {
		return fmt.Errorf("redis record TOTP step-up: %w", err)
	}
	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

// SetAuthMethod implements BFFSessionStore. It atomically records the
// authentication method used during the login ceremony, preserving the
// remaining TTL.
func (s *RedisBFFSessionStore) SetAuthMethod(ctx context.Context, requestID string, method oidc.AuthMethod) error {
	result, err := setAuthMethodScript.Run(ctx, s.client,
		[]string{sessionKey(requestID)},
		string(method),
	).Int()
	if err != nil {
		return fmt.Errorf("redis setauthmethod script: %w", err)
	}

	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

func (s *RedisBFFSessionStore) SetConsentPending(ctx context.Context, requestID string) error {
	result, err := setConsentPendingScript.Run(ctx, s.client, []string{sessionKey(requestID)}).Int()
	if err != nil {
		return fmt.Errorf("redis set-consent-pending script: %w", err)
	}
	if result == 0 {
		return ErrBFFSessionNotFound
	}
	return nil
}

func (s *RedisBFFSessionStore) Consume(ctx context.Context, requestID string) (BFFSessionRecord, error) {
	data, err := s.client.GetDel(ctx, sessionKey(requestID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return BFFSessionRecord{}, ErrBFFSessionNotFound
	}
	if err != nil {
		return BFFSessionRecord{}, fmt.Errorf("redis GETDEL: %w", err)
	}
	var record BFFSessionRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return BFFSessionRecord{}, fmt.Errorf("unmarshal consumed bff session: %w", err)
	}
	if time.Now().After(record.ExpiresAt) {
		return BFFSessionRecord{}, ErrBFFSessionExpired
	}
	return record, nil
}

// Delete implements BFFSessionStore. It removes the session record. This is a
// no-op if the session does not exist (consistent with the interface contract).
func (s *RedisBFFSessionStore) Delete(ctx context.Context, requestID string) error {
	if err := s.client.Del(ctx, sessionKey(requestID)).Err(); err != nil {
		return fmt.Errorf("redis DEL: %w", err)
	}
	return nil
}
