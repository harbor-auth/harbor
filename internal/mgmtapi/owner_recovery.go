package mgmtapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/recoverymail"
	"github.com/harbor-auth/harbor/internal/signup"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const ownerSettingsAssertionCookie = "__Host-harbor-owner-assertion"
const recoveryCodesChangeBinding = "account-recovery-code-rotation-v1"

type ownerRecoveryState struct {
	Policy                       string `json:"policy"`
	HasPrimary                   bool   `json:"has_primary"`
	HasBackup                    bool   `json:"has_backup"`
	HasPending                   bool   `json:"has_pending"`
	PendingChallengeID           string `json:"pending_challenge_id,omitempty"`
	PendingVerified              bool   `json:"pending_verified,omitempty"`
	OwnerEligible                bool   `json:"owner_eligible"`
	AuthenticatorFactorID        string `json:"authenticator_factor_id,omitempty"`
	AuthenticatorRecoveryEnabled bool   `json:"authenticator_recovery_enabled"`
}

type ownerContactRequest struct {
	Address string `json:"address"`
}
type ownerContactVerifyRequest struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
}
type ownerIntentRequest struct {
	ChallengeID string `json:"challenge_id"`
}
type ownerAuthenticatorIntentRequest struct {
	FactorID string `json:"factor_id"`
}
type ownerIntentResponse struct {
	IntentID string                        `json:"intent_id"`
	Options  *protocol.CredentialAssertion `json:"options"`
}
type ownerAssertionFinishRequest struct {
	IntentID  string          `json:"intent_id"`
	Assertion json.RawMessage `json:"assertion"`
}

func (s *Server) ownerCaller(w http.ResponseWriter, r *http.Request) (uuid.UUID, string, bool) {
	user, ok := s.mfaUserID(w, r)
	if !ok {
		return uuid.Nil, "", false
	}
	sessionSource, ok := s.callerSource.(CallerSessionSource)
	if !ok || sessionSource.SessionID(r.Context()) == "" {
		s.writeError(w, http.StatusUnauthorized, "unauthorized", "user authentication required")
		return uuid.Nil, "", false
	}
	id, err := uuid.Parse(user)
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "unauthorized", "user authentication required")
		return uuid.Nil, "", false
	}
	return id, sessionSource.SessionID(r.Context()), true
}

func (s *Server) GetOwnerRecoveryState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if s.ownerRecovery == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	uid, _, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	if s.ownerRecovery.primaryContactEnsurer == nil || s.ownerRecovery.primaryContactEnsurer.EnsurePrimaryRecoveryContact(r.Context(), uid.String(), s.ownerRecovery.region) != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	state, err := db.New(s.ownerRecovery.pool).GetAccountSecurityState(r.Context(), db.GetAccountSecurityStateParams{UserID: pgtype.UUID{Bytes: uid, Valid: true}, Region: s.ownerRecovery.region})
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	contacts, err := db.New(s.ownerRecovery.pool).ListActiveRecoveryContacts(r.Context(), db.ListActiveRecoveryContactsParams{UserID: pgtype.UUID{Bytes: uid, Valid: true}, Region: s.ownerRecovery.region})
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	result := ownerRecoveryState{Policy: state.RecoveryPolicy, AuthenticatorRecoveryEnabled: state.RecoveryAuthenticatorEnabled}
	if err := s.ownerRecovery.pool.QueryRow(r.Context(), `
SELECT COALESCE((SELECT id::text FROM mfa_factors
 WHERE user_id=$1 AND region=$2 AND type='totp' AND used
 ORDER BY created_at DESC, id LIMIT 1), '')
`, uid, s.ownerRecovery.region).Scan(&result.AuthenticatorFactorID); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	for _, c := range contacts {
		if c.Role == "primary" {
			result.HasPrimary = true
		}
		if c.Role == "backup" {
			result.HasBackup = true
		}
	}
	var pendingID pgtype.UUID
	var pendingVerified pgtype.Timestamptz
	err = s.ownerRecovery.pool.QueryRow(r.Context(), `SELECT id,verified_at FROM pending_recovery_contacts WHERE user_id=$1 AND region=$2 AND expires_at>now() AND attempts<5`, uid, s.ownerRecovery.region).Scan(&pendingID, &pendingVerified)
	if err == nil {
		result.HasPending = true
		result.PendingChallengeID = uuid.UUID(pendingID.Bytes).String()
		result.PendingVerified = pendingVerified.Valid
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	if err := s.ownerRecovery.pool.QueryRow(r.Context(), `SELECT EXISTS (
 SELECT 1 FROM business_recovery_eligibility e
 JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
 LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
 JOIN account_security_state a ON a.user_id=e.user_id AND a.region=e.region
 WHERE e.user_id=$1 AND e.region=$2 AND e.owner_eligible AND e.operation='record'
  AND e.expires_at>now() AND b.expires_at>now() AND b.session_version=a.session_version
  AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND h.owner_eligible AND h.decision_version=e.decision_version)))`, uid, s.ownerRecovery.region).Scan(&result.OwnerEligible); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, result)
}

func (s *Server) PostOwnerRecoveryContact(w http.ResponseWriter, r *http.Request) {
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, _, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	if p := s.ownerRecovery; p.primaryContactEnsurer == nil || p.primaryContactEnsurer.EnsurePrimaryRecoveryContact(r.Context(), uid.String(), p.region) != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	var req ownerContactRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid recovery address")
		return
	}
	address, err := signup.NormalizeEmail(req.Address)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid recovery address")
		return
	}
	p := s.ownerRecovery
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	hash := p.identifierHash(p.region, address)
	var primaryHash []byte
	if err := p.pool.QueryRow(r.Context(), `SELECT address_hash FROM recovery_contacts WHERE user_id=$1 AND region=$2 AND role='primary' AND active AND verified_at IS NOT NULL`, uid, p.region).Scan(&primaryHash); err != nil || hmac.Equal(hash, primaryHash) {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "recovery address must differ from the primary address")
		return
	}
	code, err := recoverymail.GenerateCode()
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	id := uuid.New()
	addressPayload, err := recoverymail.Encrypt(p.lookupKey, p.region, recoverymail.Payload{To: address, Subject: "Pending recovery address", Body: "Encrypted pending recovery contact."})
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	verifier := ownerRecoveryCodeVerifier(p.lookupKey, p.region, id.String(), code)
	expires := pgtype.Timestamptz{Time: time.Now().UTC().Add(10 * time.Minute), Valid: true}
	tx, err := p.pool.Begin(r.Context())
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.Context())) }() //nolint:errcheck // rollback is a no-op after commit.
	q := db.New(tx)
	budgetWindow := time.Now().UTC().Truncate(time.Hour)
	budgetSubject := ownerRecoveryCodeVerifier(p.lookupKey, p.region, uid.String(), "challenge")
	_, budgetErr := q.TryConsumeRecoveryAttemptBudget(r.Context(), db.TryConsumeRecoveryAttemptBudgetParams{Region: p.region, SubjectHash: budgetSubject, WindowStartedAt: pgtype.Timestamptz{Time: budgetWindow, Valid: true}, MaxAttempts: 5})
	if budgetErr != nil {
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many recovery settings attempts")
		return
	}
	if _, err = q.CreatePendingRecoveryContact(r.Context(), db.CreatePendingRecoveryContactParams{ID: pgtype.UUID{Bytes: id, Valid: true}, AddressHash: hash, AddressEncrypted: addressPayload, CodeVerifier: verifier, ExpiresAt: expires, UserID: uidDB, Region: p.region}); err != nil {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "could not start address verification")
		return
	}
	mailPayload, err := recoverymail.Encrypt(p.lookupKey, p.region, recoverymail.Payload{To: address, Subject: "Verify your Harbor recovery email", Body: "Use this code to verify the recovery email address: " + code + ". It expires in 10 minutes."})
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	if _, err = q.InsertRecoverySettingsMail(r.Context(), db.InsertRecoverySettingsMailParams{ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, IdempotencyKey: uuid.NewString(), PayloadEncrypted: mailPayload, UserID: uidDB, Region: p.region}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "could not send verification message")
		return
	}
	s.writeJSON(w, http.StatusAccepted, map[string]string{"challenge_id": id.String(), "expires_in": "600s"})
}

func (s *Server) PostOwnerRecoveryContactVerify(w http.ResponseWriter, r *http.Request) {
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, _, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	var req ownerContactVerifyRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) != nil || len(req.Code) < 6 || len(req.Code) > 16 {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid verification code")
		return
	}
	id, err := uuid.Parse(req.ChallengeID)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid verification code")
		return
	}
	p := s.ownerRecovery
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	idDB := pgtype.UUID{Bytes: id, Valid: true}
	tx, err := p.pool.Begin(r.Context())
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "verification unavailable")
		return
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.Context())) }() //nolint:errcheck // rollback is a no-op after commit.
	q := db.New(tx)
	if _, err = q.LockRecoveryAccount(r.Context(), db.LockRecoveryAccountParams{UserID: uidDB, Region: p.region}); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "verification unavailable")
		return
	}
	pending, err := q.GetPendingRecoveryContact(r.Context(), db.GetPendingRecoveryContactParams{ID: idDB, UserID: uidDB, Region: p.region})
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "verification unavailable")
		return
	}
	if !hmac.Equal(pending.CodeVerifier, ownerRecoveryCodeVerifier(p.lookupKey, p.region, req.ChallengeID, req.Code)) {
		if _, err = q.IncrementPendingRecoveryContactAttempt(r.Context(), db.IncrementPendingRecoveryContactAttemptParams{ID: idDB, UserID: uidDB, Region: p.region}); err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "verification unavailable")
			return
		}
		if err = tx.Commit(r.Context()); err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "verification unavailable")
			return
		}
		s.writeError(w, http.StatusBadRequest, "invalid_request", "verification unavailable")
		return
	}
	verifiedRows, err := q.VerifyPendingRecoveryContact(r.Context(), db.VerifyPendingRecoveryContactParams{ID: idDB, UserID: uidDB, Region: p.region, CodeVerifier: pending.CodeVerifier})
	if err != nil || verifiedRows != 1 {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "verification unavailable")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "verification unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "verified"})
}

func (s *Server) PostOwnerRecoveryAssertionBegin(w http.ResponseWriter, r *http.Request) {
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, sessionID, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	p := s.ownerRecovery
	var req ownerIntentRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "verified address challenge required")
		return
	}
	if p.settingsPasskeys == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "passkey verification unavailable")
		return
	}
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	var challengeDB pgtype.UUID
	var changeHash []byte
	if req.ChallengeID != "" {
		challengeID, err := uuid.Parse(req.ChallengeID)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "invalid_request", "verified address challenge required")
			return
		}
		challengeDB = pgtype.UUID{Bytes: challengeID, Valid: true}
		pending, err := db.New(p.pool).GetPendingRecoveryContact(r.Context(), db.GetPendingRecoveryContactParams{ID: challengeDB, UserID: uidDB, Region: p.region})
		if err != nil || !pending.VerifiedAt.Valid {
			s.writeError(w, http.StatusConflict, "recovery_settings_incomplete", "verify a second address first")
			return
		}
		changeHash = pending.AddressHash
	} else {
		contacts, err := db.New(p.pool).ListActiveRecoveryContacts(r.Context(), db.ListActiveRecoveryContactsParams{UserID: uidDB, Region: p.region})
		if err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
			return
		}
		for _, contact := range contacts {
			if contact.Role == "backup" {
				changeHash = contact.AddressHash
			}
		}
		if len(changeHash) == 0 {
			s.writeError(w, http.StatusConflict, "recovery_settings_incomplete", "verify a second address first")
			return
		}
	}
	eligible := false
	if err := p.pool.QueryRow(r.Context(), `SELECT EXISTS (
 SELECT 1 FROM business_recovery_eligibility e
 JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
 LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
 JOIN account_security_state a ON a.user_id=e.user_id AND a.region=e.region
 WHERE e.user_id=$1 AND e.region=$2 AND e.owner_eligible AND e.operation='record'
  AND e.expires_at>now() AND b.expires_at>now() AND b.session_version=a.session_version
  AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND h.owner_eligible AND h.decision_version=e.decision_version)))`, uid, p.region).Scan(&eligible); err != nil || !eligible {
		s.writeError(w, http.StatusForbidden, "owner_ineligible", "current owner eligibility is required")
		return
	}
	options, key, err := p.settingsPasskeys.BeginLogin(r.Context(), uid[:])
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "passkey_required", "passkey assertion required")
		return
	}
	intent := uuid.New()
	expiry := pgtype.Timestamptz{Time: time.Now().UTC().Add(5 * time.Minute), Valid: true}
	keyHash := sha256.Sum256([]byte(key))
	if err := db.New(p.pool).CreateRecoverySettingsIntent(r.Context(), db.CreateRecoverySettingsIntentParams{ID: pgtype.UUID{Bytes: intent, Valid: true}, SessionID: sessionID, WebauthnSessionHash: keyHash[:], PendingContactID: challengeDB, ChangeHash: changeHash, OwnerEligible: true, ExpiresAt: expiry, UserID: uidDB, Region: p.region}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "passkey assertion unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ownerSettingsAssertionCookie, Value: key, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 300})
	s.writeJSON(w, http.StatusOK, ownerIntentResponse{IntentID: intent.String(), Options: options})
}

// PostRecoveryAuthenticatorAssertionBegin binds a fresh passkey assertion to
// one active TOTP factor before that factor can be used for account recovery.
func (s *Server) PostRecoveryAuthenticatorAssertionBegin(w http.ResponseWriter, r *http.Request) {
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, sessionID, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	var req ownerAuthenticatorIntentRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "active authenticator required")
		return
	}
	factor, err := uuid.Parse(req.FactorID)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "active authenticator required")
		return
	}
	p := s.ownerRecovery
	if p.settingsPasskeys == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "passkey verification unavailable")
		return
	}
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	factorDB := pgtype.UUID{Bytes: factor, Valid: true}
	var active bool
	if err := p.pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM mfa_factors WHERE id=$1 AND user_id=$2 AND region=$3 AND type='totp' AND used)`, factor, uid, p.region).Scan(&active); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	if !active {
		s.writeError(w, http.StatusConflict, "recovery_settings_incomplete", "confirm the authenticator first")
		return
	}
	options, key, err := p.settingsPasskeys.BeginLogin(r.Context(), uid[:])
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "passkey_required", "passkey assertion required")
		return
	}
	intent := uuid.New()
	keyHash := sha256.Sum256([]byte(key))
	if err := db.New(p.pool).CreateRecoverySettingsIntent(r.Context(), db.CreateRecoverySettingsIntentParams{
		ID: pgtype.UUID{Bytes: intent, Valid: true}, SessionID: sessionID, WebauthnSessionHash: keyHash[:],
		FactorID: factorDB, ChangeHash: factor[:], OwnerEligible: false,
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().UTC().Add(5 * time.Minute), Valid: true}, UserID: uidDB, Region: p.region,
	}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "passkey assertion unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ownerSettingsAssertionCookie, Value: key, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 300})
	s.writeJSON(w, http.StatusOK, ownerIntentResponse{IntentID: intent.String(), Options: options})
}

// PostRecoveryCodesAssertionBegin starts a fresh passkey check for creating or
// rotating account recovery codes. The intent is bound to this session and
// exact change; MFA fallback codes use a separate endpoint and store.
func (s *Server) PostRecoveryCodesAssertionBegin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, sessionID, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	p := s.ownerRecovery
	if p.settingsPasskeys == nil || s.recoveryCodes == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	options, key, err := p.settingsPasskeys.BeginLogin(r.Context(), uid[:])
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "passkey_required", "passkey assertion required")
		return
	}
	intent := uuid.New()
	keyHash := sha256.Sum256([]byte(key))
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	var policyVersion int64
	if err := p.pool.QueryRow(r.Context(), `SELECT policy_version FROM account_security_state WHERE user_id=$1 AND region=$2`, uid, p.region).Scan(&policyVersion); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	changeBinding := []byte(recoveryCodesChangeBinding + ":" + strconv.FormatInt(policyVersion, 10))
	if err := db.New(p.pool).CreateRecoverySettingsIntent(r.Context(), db.CreateRecoverySettingsIntentParams{
		ID: pgtype.UUID{Bytes: intent, Valid: true}, SessionID: sessionID, WebauthnSessionHash: keyHash[:],
		ChangeHash: changeBinding, ExpiresAt: pgtype.Timestamptz{Time: time.Now().UTC().Add(5 * time.Minute), Valid: true},
		UserID: uidDB, Region: p.region,
	}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "passkey assertion unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ownerSettingsAssertionCookie, Value: key, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 300})
	s.writeJSON(w, http.StatusOK, ownerIntentResponse{IntentID: intent.String(), Options: options})
}

func (s *Server) PostOwnerRecoveryAssertionFinish(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, sessionID, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	var req ownerAssertionFinishRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req) != nil || len(req.Assertion) == 0 {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "passkey assertion required")
		return
	}
	intentID, err := uuid.Parse(req.IntentID)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "passkey assertion unavailable")
		return
	}
	cookie, err := r.Cookie(ownerSettingsAssertionCookie)
	if err != nil || cookie.Value == "" {
		s.writeError(w, http.StatusUnauthorized, "passkey_required", "passkey assertion required")
		return
	}
	if _, _, err = s.ownerRecovery.settingsPasskeys.FinishLogin(r.Context(), uid[:], cookie.Value, strings.NewReader(string(req.Assertion))); err != nil {
		s.writeError(w, http.StatusUnauthorized, "passkey_required", "passkey assertion required")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ownerSettingsAssertionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	tx, err := s.ownerRecovery.pool.Begin(r.Context())
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.Context())) }() //nolint:errcheck // rollback is a no-op after commit.
	q := db.New(tx)
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	intentDB := pgtype.UUID{Bytes: intentID, Valid: true}
	if _, err = q.LockRecoveryAccount(r.Context(), db.LockRecoveryAccountParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery settings changed")
		return
	}
	intent, err := q.LockRecoverySettingsIntent(r.Context(), db.LockRecoverySettingsIntentParams{ID: intentDB, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID})
	if err != nil {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion expired or used")
		return
	}
	assertionSessionHash := sha256.Sum256([]byte(cookie.Value))
	if !hmac.Equal(intent.WebauthnSessionHash, assertionSessionHash[:]) {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion is bound to another change")
		return
	}
	var rows int64
	codeIntentPrefix := recoveryCodesChangeBinding + ":"
	if strings.HasPrefix(string(intent.ChangeHash), codeIntentPrefix) {
		expectedVersion, parseErr := strconv.ParseInt(strings.TrimPrefix(string(intent.ChangeHash), codeIntentPrefix), 10, 64)
		state, stateErr := q.GetAccountSecurityState(r.Context(), db.GetAccountSecurityStateParams{UserID: uidDB, Region: s.ownerRecovery.region})
		if parseErr != nil || stateErr != nil || expectedVersion != state.PolicyVersion {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery settings changed; start again")
			return
		}
		codes, generateErr := s.recoveryCodes.GenerateCodes(identity.DefaultCodeCount)
		if generateErr != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
			return
		}
		type stagedCode struct {
			Hash []byte `json:"hash"`
			Salt []byte `json:"salt"`
		}
		staged := make([]stagedCode, 0, len(codes))
		plaintext := make([]string, 0, len(codes))
		for _, code := range codes {
			staged = append(staged, stagedCode{Hash: code.Hash, Salt: code.Salt})
			plaintext = append(plaintext, code.Plaintext)
		}
		stagedJSON, marshalErr := json.Marshal(staged)
		if marshalErr != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
			return
		}
		rows, err = q.StageRecoverySettingsCodes(r.Context(), db.StageRecoverySettingsCodesParams{ID: intentDB, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID, StagedCodes: stagedJSON})
		if err != nil || rows != 1 {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion expired or used")
			return
		}
		rows, err = q.ConsumeRecoverySettingsIntent(r.Context(), db.ConsumeRecoverySettingsIntentParams{ID: intentDB, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID})
		if err != nil || rows != 1 {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion expired or used")
			return
		}
		if err = tx.Commit(r.Context()); err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
			return
		}
		s.writeJSON(w, http.StatusOK, recoveryCodesResponse{Codes: plaintext, Count: len(plaintext)})
		return
	}
	if intent.PendingContactID.Valid {
		contactID := pgtype.UUID{Bytes: uuid.New(), Valid: true}
		rows, err = q.ActivatePendingRecoveryContact(r.Context(), db.ActivatePendingRecoveryContactParams{ID: intent.PendingContactID, UserID: uidDB, Region: s.ownerRecovery.region, ContactID: contactID})
		if err != nil || rows != 1 {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "verified address is no longer available")
			return
		}
		rows, err = q.DeletePendingRecoveryContact(r.Context(), db.DeletePendingRecoveryContactParams{ID: intent.PendingContactID, UserID: uidDB, Region: s.ownerRecovery.region})
		if err != nil || rows != 1 {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "verified address is no longer available")
			return
		}
	}
	if intent.OwnerEligible {
		rows, err = q.EnableBusinessTwoEmailRecovery(r.Context(), db.EnableBusinessTwoEmailRecoveryParams{UserID: uidDB, Region: s.ownerRecovery.region, IntentID: intentDB, SessionID: sessionID})
	} else {
		if !intent.FactorID.Valid {
			s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion is bound to another change")
			return
		}
		rows, err = q.EnableRecoveryAuthenticator(r.Context(), db.EnableRecoveryAuthenticatorParams{UserID: uidDB, Region: s.ownerRecovery.region, IntentID: intentDB, SessionID: sessionID, FactorID: intent.FactorID})
	}
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	if rows != 1 && intent.OwnerEligible {
		s.writeError(w, http.StatusForbidden, "owner_ineligible", "recovery setup is not currently eligible")
		return
	}
	if rows != 1 {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "active authenticator is no longer available")
		return
	}
	if _, err = q.CancelPendingRecoveryForSettings(r.Context(), db.CancelPendingRecoveryForSettingsParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	rows, err = q.ConsumeRecoverySettingsIntent(r.Context(), db.ConsumeRecoverySettingsIntentParams{ID: intentDB, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID})
	if err != nil || rows != 1 {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "passkey assertion expired or used")
		return
	}
	contacts, err := q.ListActiveRecoveryContacts(r.Context(), db.ListActiveRecoveryContactsParams{UserID: uidDB, Region: s.ownerRecovery.region})
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	for _, c := range contacts {
		if c.Role != "primary" && c.Role != "backup" {
			continue
		}
		address, decErr := recoverymail.Decrypt(s.ownerRecovery.lookupKey, s.ownerRecovery.region, c.AddressEncrypted)
		if decErr != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
			return
		}
		payload, encErr := recoverymail.Encrypt(s.ownerRecovery.lookupKey, s.ownerRecovery.region, recoverymail.Payload{To: address.To, Subject: "Harbor recovery settings changed", Body: "Two-email recovery was enabled for your Harbor account. If you did not make this change, sign in with a passkey and review Security."})
		if encErr != nil {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
			return
		}
		mailRows, mailErr := q.InsertRecoverySettingsMail(r.Context(), db.InsertRecoverySettingsMailParams{ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, IdempotencyKey: uuid.NewString(), PayloadEncrypted: payload, UserID: uidDB, Region: s.ownerRecovery.region})
		if mailErr != nil || mailRows != 1 {
			s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
			return
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "enabled"})
}

func (s *Server) ownerSettingsMutation(w http.ResponseWriter, r *http.Request) bool {
	if s.ownerRecovery == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return false
	}
	if err := checkOwnerSettingsOrigin(r); err != nil {
		s.writeError(w, http.StatusForbidden, "csrf", "same-origin request required")
		return false
	}
	return true
}

func checkOwnerSettingsOrigin(r *http.Request) error {
	if fetchSite := r.Header.Get("Sec-Fetch-Site"); fetchSite != "" {
		if fetchSite != "same-origin" {
			return errors.New("csrf: settings mutation requires same-origin fetch metadata")
		}
		return nil
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return errors.New("csrf: settings mutation requires origin metadata")
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host != r.Host || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("csrf: settings mutation origin mismatch")
	}
	return nil
}

func ownerRecoveryCodeVerifier(key []byte, region, id, code string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("harbor-owner-recovery-code-v1\x00" + region + "\x00" + id + "\x00" + code))
	return h.Sum(nil)
}

type recoveryCodesConfirmRequest struct {
	IntentID string `json:"intent_id"`
	Code     string `json:"code"`
}

// PostRecoveryCodesConfirm consumes one code from the displayed set before
// activating its remaining salted hashes and retiring the previous set.
func (s *Server) PostRecoveryCodesConfirm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.ownerSettingsMutation(w, r) {
		return
	}
	uid, sessionID, ok := s.ownerCaller(w, r)
	if !ok {
		return
	}
	var req recoveryCodesConfirmRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&req) != nil || strings.TrimSpace(req.Code) == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "enter one of your new account recovery codes")
		return
	}
	intentID, err := uuid.Parse(req.IntentID)
	if err != nil {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery code confirmation expired; start again")
		return
	}
	tx, err := s.ownerRecovery.pool.Begin(r.Context())
	if err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.Context())) }() //nolint:errcheck // rollback is a no-op after commit.
	q := db.New(tx)
	uidDB := pgtype.UUID{Bytes: uid, Valid: true}
	if _, err = q.LockRecoveryAccount(r.Context(), db.LockRecoveryAccountParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery settings changed")
		return
	}
	intent, err := q.GetStagedRecoverySettingsCodes(r.Context(), db.GetStagedRecoverySettingsCodesParams{ID: pgtype.UUID{Bytes: intentID, Valid: true}, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID})
	expectedVersion, parseErr := strconv.ParseInt(strings.TrimPrefix(string(intent.ChangeHash), recoveryCodesChangeBinding+":"), 10, 64)
	state, stateErr := q.GetAccountSecurityState(r.Context(), db.GetAccountSecurityStateParams{UserID: uidDB, Region: s.ownerRecovery.region})
	if err != nil || parseErr != nil || !strings.HasPrefix(string(intent.ChangeHash), recoveryCodesChangeBinding+":") || stateErr != nil || state.PolicyVersion != expectedVersion {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery code confirmation expired; start again")
		return
	}
	var staged []struct {
		Hash []byte `json:"hash"`
		Salt []byte `json:"salt"`
	}
	if json.Unmarshal(intent.StagedCodes, &staged) != nil || len(staged) < 2 {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery code confirmation expired; start again")
		return
	}
	matched := -1
	for i, item := range staged {
		if identity.VerifyCode(req.Code, item.Hash, item.Salt) {
			matched = i
			break
		}
	}
	if matched < 0 {
		s.writeError(w, http.StatusUnprocessableEntity, "invalid_recovery_code", "that code does not match the new set; your current codes still work")
		return
	}
	if err = q.DeleteRecoveryCodesByUser(r.Context(), uidDB); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	createdAt := pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	params := make([]db.InsertRecoveryCodesParams, 0, len(staged)-1)
	for i, item := range staged {
		if i == matched {
			continue
		}
		params = append(params, db.InsertRecoveryCodesParams{ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, UserID: uidDB, CodeHash: item.Hash, Salt: item.Salt, CreatedAt: createdAt})
	}
	if _, err = q.InsertRecoveryCodes(r.Context(), params); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	if _, err = q.EnableBusinessProtectionFromRecoveryCodes(r.Context(), db.EnableBusinessProtectionFromRecoveryCodesParams{UserID: uidDB, Region: s.ownerRecovery.region, IntentID: pgtype.UUID{Bytes: intentID, Valid: true}, SessionID: sessionID}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery settings unavailable")
		return
	}
	rows, err := q.AdvanceRecoveryCodesVersion(r.Context(), db.AdvanceRecoveryCodesVersionParams{UserID: uidDB, Region: s.ownerRecovery.region})
	if err != nil || rows != 1 {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	if _, err = q.CancelPendingRecoveryForSettings(r.Context(), db.CancelPendingRecoveryForSettingsParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	rows, err = q.ClearStagedRecoverySettingsCodes(r.Context(), db.ClearStagedRecoverySettingsCodesParams{ID: pgtype.UUID{Bytes: intentID, Valid: true}, UserID: uidDB, Region: s.ownerRecovery.region, SessionID: sessionID})
	if err != nil || rows != 1 {
		s.writeError(w, http.StatusConflict, "recovery_settings_conflict", "recovery code confirmation expired; start again")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "account recovery code setup unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "complete"})
}
