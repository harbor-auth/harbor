package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/mfa"
	"github.com/jackc/pgx/v5/pgtype"
)

// maxMFABody caps MFA request bodies. They carry only a short TOTP or recovery
// code, so a few KB is far beyond any legitimate request and stops a flooded
// endpoint from exhausting memory (docs/DESIGN.md §6.5).
const maxMFABody = 4 * 1024

// MFAService is the narrow behaviour the MFA handlers need from the TOTP core.
// Depending on the interface (not the concrete *mfa.Service) keeps the HTTP
// layer unit-testable with a fake and free of crypto/DB wiring. It is satisfied
// by *mfa.Service (mfa.TOTPService).
type MFAService interface {
	Enroll(ctx context.Context, userID string) (*mfa.EnrollResult, error)
	Activate(ctx context.Context, userID, code string) error
	Verify(ctx context.Context, userID, code string) error
	VerifyRecoveryCode(ctx context.Context, userID, code string) error
	ListFactors(ctx context.Context, userID string) ([]mfa.Factor, error)
	Disable(ctx context.Context, userID string) error
}

// Compile-time assertion: the production *mfa.Service satisfies MFAService, so
// the wiring in cmd/harbor-mgmt can never silently drift from the handler's
// expectations.
var _ MFAService = (*mfa.Service)(nil)

type MFASessionStamper interface {
	StampMFAStepUp(ctx context.Context, userID string, verifiedAt time.Time) error
}

// ErrStepUpNotPermittedForSession is the mgmtapi-level mirror of
// bff.ErrStepUpNotPermittedForSession (M3): a StampMFAStepUp implementation
// should return an error satisfying errors.Is(err, ErrStepUpNotPermittedForSession)
// when the caller's session is not eligible to record a step-up, so
// PostMFAVerify/PostMFAVerifyRecovery can map it to 403 rather than the
// generic 503 every OTHER StampMFAStepUp failure gets. mgmtapi deliberately
// does not import internal/bff (see MFASessionStamper/MFAEnrollmentGuard's
// adapter pattern — the concrete bff-backed implementations live in
// cmd/harbor-mgmt), so this is mgmtapi's own sentinel; cmd/harbor-mgmt's
// bffMFASessionStamper translates bff's sentinel into this one.
//
// This is the backstop, not the primary defense: the mfaEnrollmentGuard
// pre-check in PostMFAVerify/PostMFAVerifyRecovery below refuses an
// ineligible session BEFORE mfa.Verify/VerifyRecoveryCode ever runs, so the
// caller's code is never spent on a request that was always going to be
// refused. This sentinel only matters when that guard is nil (unwired) and
// the load-bearing bff.RecordTOTPStepUp check is what catches it instead —
// in that case the code WAS already spent, but the response must still read
// 403 (a client/session-shape problem), not 503 (an infrastructure fault).
var ErrStepUpNotPermittedForSession = errors.New("mgmtapi: this session is not permitted to record a step-up verification")

// MFAEnrollmentGuard reports whether the caller's CURRENT session (not just
// their user account) is permitted to enroll a new TOTP factor (M3). A
// session this browser never proved ownership of via the /authorize nonce
// cookie — today, that's exactly the corporate-SSO handoff's federated
// session (cmd/harbor-mgmt/sso.go's wireSSOLoginRoute) — must not be able to
// self-enroll a factor whose only purpose, from that session's perspective,
// would be to manufacture a step-up verification. This is checked here as
// defense-in-depth, ahead of the (load-bearing) refusal in
// bff.RecordTOTPStepUp, which independently blocks the SAME sessions from
// ever having a step-up recorded regardless of whether enrollment happened.
type MFAEnrollmentGuard interface {
	// EnrollmentAllowed reports whether the request's session may enroll a
	// new MFA factor.
	EnrollmentAllowed(ctx context.Context) bool
}

// mfaCodeRequest is the JSON body for the code-carrying MFA endpoints (activate,
// verify, verify-recovery).
type mfaCodeRequest struct {
	Code string `json:"code"`
}

// mfaEnrollResponse is the POST /mfa/enroll success body. It carries the only
// plaintext material the user will ever see: the base32 secret (for manual
// entry), the otpauth:// provisioning URI (rendered as a QR code), and the
// single-use recovery codes. None of it is persisted in the clear.
type mfaEnrollResponse struct {
	FactorID        string   `json:"factor_id"`
	Secret          string   `json:"secret"`
	ProvisioningURI string   `json:"provisioning_uri"`
	RecoveryCodes   []string `json:"recovery_codes"`
}

// mfaFactor is the PII-free metadata view of a single enrolled factor.
type mfaFactor struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Used      bool   `json:"used"`
	CreatedAt string `json:"created_at"`
}

// mfaFactorsResponse is the GET /mfa/factors success body.
type mfaFactorsResponse struct {
	Factors []mfaFactor `json:"factors"`
	Count   int         `json:"count"`
}

// mfaStatusResponse is the generic success body for the verify/activate
// endpoints, reporting the outcome without echoing any secret.
type mfaStatusResponse struct {
	Status string `json:"status"`
}

// mfaUserID resolves the authenticated user id from the BFF session context,
// writing a 401 and returning ok=false when absent. Every MFA endpoint is for
// an already-authenticated user managing their own factors.
func (s *Server) mfaUserID(w http.ResponseWriter, r *http.Request) (string, bool) {
	var userID string
	if s.callerSource != nil {
		userID = s.callerSource.CallerID(r.Context())
	}
	if userID == "" {
		s.writeError(w, http.StatusUnauthorized, "unauthorized", "user authentication required")
		return "", false
	}
	if s.abuseGate != nil {
		sessionSource, ok := s.callerSource.(CallerSessionSource)
		if !ok || !s.abuseGate.Check(r.Context(), "mfa", userID, sessionSource.SessionID(r.Context()), abuseSource(r)) {
			s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return "", false
		}
	}
	return userID, true
}

// decodeMFACode reads and validates a code-carrying MFA request body, writing a
// 400 and returning ok=false on a malformed or empty payload.
func (s *Server) decodeMFACode(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMFABody)
	var req mfaCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON request body")
		return "", false
	}
	if req.Code == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "code is required")
		return "", false
	}
	return req.Code, true
}

// PostMFAEnroll handles POST /mfa/enroll — it begins TOTP enrollment for the
// authenticated user, returning the shared secret, provisioning URI, and
// single-use recovery codes exactly once. The new factor is PENDING until
// confirmed via POST /mfa/activate.
//
// Responses:
//   - 201 Created             on success ({factor_id, secret, provisioning_uri, recovery_codes})
//   - 401 Unauthorized        missing authenticated user
//   - 403 Forbidden           the session is not permitted to enroll a new factor (M3)
//   - 409 Conflict            user already has an active TOTP factor
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error enrollment failure
func (s *Server) PostMFAEnroll(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}
	if s.mfaEnrollmentGuard != nil && !s.mfaEnrollmentGuard.EnrollmentAllowed(r.Context()) {
		s.writeError(w, http.StatusForbidden, "mfa_enrollment_not_permitted", "this session is not permitted to enroll a new MFA factor")
		return
	}

	res, err := s.mfa.Enroll(r.Context(), userID)
	if err != nil {
		if errors.Is(err, mfa.ErrAlreadyEnrolled) {
			s.writeError(w, http.StatusConflict, "already_enrolled", "an active TOTP factor is already enrolled")
			return
		}
		s.logger.ErrorContext(r.Context(), "mgmtapi: MFA enroll failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "failed to begin MFA enrollment")
		return
	}

	s.writeJSON(w, http.StatusCreated, mfaEnrollResponse{
		FactorID:        res.FactorID,
		Secret:          res.Secret,
		ProvisioningURI: res.ProvisioningURI,
		RecoveryCodes:   res.RecoveryCodes,
	})
}

// PostMFAActivate handles POST /mfa/activate — it confirms a pending TOTP
// enrollment by verifying the user can produce a valid code, promoting the
// factor to active.
//
// Responses:
//   - 200 OK                  on success ({status:"activated"})
//   - 400 Bad Request         malformed body, or no pending enrollment
//   - 401 Unauthorized        missing authenticated user, or invalid code
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error activation failure
func (s *Server) PostMFAActivate(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}
	code, ok := s.decodeMFACode(w, r)
	if !ok {
		return
	}

	if err := s.mfa.Activate(r.Context(), userID, code); err != nil {
		s.writeMFAVerifyError(w, r, err, "failed to activate MFA")
		return
	}
	s.writeJSON(w, http.StatusOK, mfaStatusResponse{Status: "activated"})
}

// PostMFAVerify handles POST /mfa/verify — it validates a TOTP code against the
// user's active factor for a step-up challenge.
//
// Responses:
//   - 200 OK                  on success ({status:"verified"})
//   - 400 Bad Request         malformed body, or no active factor
//   - 401 Unauthorized        missing authenticated user, or invalid code
//   - 403 Forbidden           the session is not permitted to record a step-up (M3)
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error verification failure
func (s *Server) PostMFAVerify(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}
	if s.mfaSessionStamper == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA session binding is unavailable")
		return
	}
	// M3: refuse a session RecordTOTPStepUp would never stamp BEFORE the code
	// is verified, not after — otherwise a real, single-use TOTP code (and,
	// worse, a burned recovery code — see PostMFAVerifyRecovery) is spent on
	// a request that was always going to be refused. See
	// mfaEnrollmentGuard's doc comment for why a nil guard here is safe (the
	// load-bearing check below still refuses to stamp, it just does so after
	// the code was already consumed).
	if s.mfaEnrollmentGuard != nil && !s.mfaEnrollmentGuard.EnrollmentAllowed(r.Context()) {
		s.writeError(w, http.StatusForbidden, "step_up_not_permitted", "this session is not permitted to record a step-up verification")
		return
	}
	code, ok := s.decodeMFACode(w, r)
	if !ok {
		return
	}

	if err := s.mfa.Verify(r.Context(), userID, code); err != nil {
		s.writeMFAVerifyError(w, r, err, "failed to verify MFA code")
		return
	}
	if err := s.mfaSessionStamper.StampMFAStepUp(r.Context(), userID, time.Now()); err != nil {
		s.writeMFAStepUpStampError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, mfaStatusResponse{Status: "verified"})
}

// PostMFAVerifyRecovery handles POST /mfa/verify-recovery — it validates a
// single-use recovery code and burns it on success.
//
// Responses:
//   - 200 OK                  on success ({status:"verified"})
//   - 400 Bad Request         malformed body
//   - 401 Unauthorized        missing authenticated user, or invalid code
//   - 403 Forbidden           the session is not permitted to record a step-up (M3)
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error verification failure
func (s *Server) PostMFAVerifyRecovery(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}
	if s.mfaSessionStamper == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA session binding is unavailable")
		return
	}
	// M3: refuse BEFORE the recovery code is verified — a recovery code is
	// single-use and burned on a successful VerifyRecoveryCode call, so
	// catching an ineligible session only after that call (as the
	// StampMFAStepUp error path used to) meant the refusal cost the user one
	// of their limited recovery codes for nothing. See PostMFAVerify's
	// matching comment.
	if s.mfaEnrollmentGuard != nil && !s.mfaEnrollmentGuard.EnrollmentAllowed(r.Context()) {
		s.writeError(w, http.StatusForbidden, "step_up_not_permitted", "this session is not permitted to record a step-up verification")
		return
	}
	code, ok := s.decodeMFACode(w, r)
	if !ok {
		return
	}

	if err := s.mfa.VerifyRecoveryCode(r.Context(), userID, code); err != nil {
		s.writeMFAVerifyError(w, r, err, "failed to verify recovery code")
		return
	}
	if err := s.mfaSessionStamper.StampMFAStepUp(r.Context(), userID, time.Now()); err != nil {
		s.writeMFAStepUpStampError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, mfaStatusResponse{Status: "verified"})
}

// GetMFAFactors handles GET /mfa/factors — it lists the authenticated user's
// enrolled MFA factors as PII-free metadata (never secrets or hashes).
//
// Responses:
//   - 200 OK                  on success ({factors, count})
//   - 401 Unauthorized        missing authenticated user
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error listing failure
func (s *Server) GetMFAFactors(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}

	factors, err := s.mfa.ListFactors(r.Context(), userID)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "mgmtapi: MFA factor listing failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "failed to list MFA factors")
		return
	}

	out := make([]mfaFactor, 0, len(factors))
	for _, f := range factors {
		out = append(out, mfaFactor{
			ID:        f.ID,
			Type:      string(f.Type),
			Used:      f.Used,
			CreatedAt: f.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	s.writeJSON(w, http.StatusOK, mfaFactorsResponse{Factors: out, Count: len(out)})
}

// DeleteMFAFactor handles DELETE /mfa/factors/{id} — it disables MFA for the
// authenticated user. Harbor allows a single active TOTP factor per user, so
// removing it also clears the associated recovery codes: the user is returned
// to an MFA-disabled state and the step-up gate stops challenging them. The
// {id} path segment identifies the factor the client is acting on; deletion is
// always scoped to the authenticated user's own factors.
//
// Responses:
//   - 204 No Content          on success
//   - 400 Bad Request         missing factor id
//   - 401 Unauthorized        missing authenticated user
//   - 503 Service Unavailable MFA not wired
//   - 500 Internal Server Error deletion failure
func (s *Server) DeleteMFAFactor(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.mfaUserID(w, r)
	if !ok {
		return
	}
	if s.mfa == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA is not configured on this instance")
		return
	}
	if r.PathValue("id") == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "factor id is required")
		return
	}
	if s.ownerRecovery != nil {
		uid, err := uuid.Parse(userID)
		if err != nil {
			s.writeError(w, http.StatusUnauthorized, "unauthorized", "invalid account session")
			return
		}
		uidDB := pgtype.UUID{Bytes: uid, Valid: true}
		tx, err := s.ownerRecovery.pool.Begin(r.Context())
		if err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
			return
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(r.Context())) }() //nolint:errcheck // rollback is a no-op after commit.
		q := db.New(tx)
		lockParams := db.LockRecoveryAccountParams{UserID: uidDB, Region: s.ownerRecovery.region}
		if _, err = q.LockRecoveryAccount(r.Context(), lockParams); err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
			return
		}
		state, err := q.GetRecoveryAuthenticatorRemovalState(r.Context(), db.GetRecoveryAuthenticatorRemovalStateParams{UserID: uidDB, Region: s.ownerRecovery.region})
		hasTwoEmail, ok := state.HasTwoEmail.(bool)
		if err != nil || !ok {
			s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
			return
		}
		if !identity.CanRemoveRecoveryAuthenticatorWithBusinessProtection(identity.RecoveryPolicy(state.RecoveryPolicy), state.BusinessProtected, state.RecoveryAuthenticatorEnabled, state.HasActiveFactor, state.HasPrimary, hasTwoEmail, state.HasSavedCode, state.HasSparePasskey) {
			s.writeError(w, http.StatusConflict, "recovery_backup_required", "add another recovery method before removing this authenticator")
			return
		}
		if err = q.DeleteMFAFactorsByUser(r.Context(), db.DeleteMFAFactorsByUserParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
			s.writeError(w, http.StatusInternalServerError, "server_error", "failed to disable MFA")
			return
		}
		if state.RecoveryAuthenticatorEnabled {
			if _, err = q.DisableRecoveryAuthenticatorAfterMFARemoval(r.Context(), db.DisableRecoveryAuthenticatorAfterMFARemovalParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
				s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
				return
			}
			if _, err = q.CancelPendingRecoveryForSettings(r.Context(), db.CancelPendingRecoveryForSettingsParams{UserID: uidDB, Region: s.ownerRecovery.region}); err != nil {
				s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
				return
			}
		}
		if err = tx.Commit(r.Context()); err != nil {
			s.writeError(w, http.StatusServiceUnavailable, "recovery settings unavailable", "recovery settings unavailable")
			return
		}
	} else if err := s.mfa.Disable(r.Context(), userID); err != nil {
		s.logger.ErrorContext(r.Context(), "mgmtapi: MFA disable failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "failed to disable MFA")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeMFAStepUpStampError maps a StampMFAStepUp failure to an HTTP response.
// ErrStepUpNotPermittedForSession — the M3 backstop for when
// mfaEnrollmentGuard was nil (unwired) and the pre-check in
// PostMFAVerify/PostMFAVerifyRecovery never ran — is 403, a session/client
// problem, distinct from every OTHER StampMFAStepUp failure (missing
// session, store outage, ...), which stays the generic 503 it always was.
func (s *Server) writeMFAStepUpStampError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrStepUpNotPermittedForSession) {
		s.writeError(w, http.StatusForbidden, "step_up_not_permitted", "this session is not permitted to record a step-up verification")
		return
	}
	s.logger.ErrorContext(r.Context(), "mgmtapi: MFA step-up stamp failed", "error", err)
	s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "MFA session binding is unavailable")
}

// writeMFAVerifyError maps a code-verification error to an HTTP response. A
// mismatched code is a uniform 401 and an absent factor a 400; any other error
// is an internal fault (logged, generic 500). Keeping invalid-code responses
// uniform ensures the reply never discloses more than "that code did not work".
func (s *Server) writeMFAVerifyError(w http.ResponseWriter, r *http.Request, err error, serverMsg string) {
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		s.writeError(w, http.StatusUnauthorized, "invalid_code", "invalid code")
	case errors.Is(err, mfa.ErrNotEnrolled):
		s.writeError(w, http.StatusBadRequest, "not_enrolled", "no MFA factor is enrolled")
	default:
		s.logger.ErrorContext(r.Context(), "mgmtapi: MFA verification failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", serverMsg)
	}
}
