package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/harbor-auth/harbor/internal/gen/signupapi"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/region"
	"github.com/harbor-auth/harbor/internal/relay"
	"github.com/harbor-auth/harbor/internal/telemetry"
)

// Enroller is the narrow behaviour the enrollment handler needs from
// identity.Enroller. Depending on the interface (not the concrete type) keeps
// the HTTP layer unit-testable with a fake and free of crypto/DB wiring.
type Enroller interface {
	Enroll(ctx context.Context, rawRegion string) (identity.EnrollResult, error)
}

// Server holds the dependencies for harbor-mgmt's cold-path HTTP surface
// (docs/DESIGN.md §4.2, §11.1). Today that is the enrollment front door;
// consent/audit/admin routes are layered on here in later work.
type Server struct {
	emailSignup  EmailSignup
	signupRegion string
	// enroller performs user enrollment. It may be nil in the dev-scaffold mode
	// (no DATABASE_URL / HARBOR_KEK_SECRET); PostEnroll then returns 503 rather
	// than panicking, so the binary still serves liveness.
	enroller Enroller
	// sessions, when non-nil, stores the enrollment→passkey handoff: after a
	// successful POST /enroll/verify the new user's handle is saved under a fresh key
	// and returned as an HttpOnly cookie for the registration ceremony to read
	// (docs/DESIGN.md §9, §11.1). Nil leaves the cookie unset (dev-scaffold mode).
	sessions EnrollmentSessionStore
	// clientReg, when non-nil, persists dynamically-registered clients for the
	// RFC 7591 POST /register endpoint. Nil puts /register into a 503 state.
	clientReg ClientRegistrationStore
	// clientMgmt, when non-nil, backs the RFC 7592 client configuration
	// endpoints (GET/PUT/DELETE /register/{client_id}). It is wired from the same
	// store as clientReg when that store also satisfies ClientManagementStore
	// (clients.DBClientRegistrationStore does). Nil puts those routes in a 503
	// state.
	clientMgmt ClientManagementStore
	// registrationBaseURL is the external base URL used to build each client's
	// RFC 7592 registration_client_uri ({base}/register/{client_id}).
	registrationBaseURL string
	// initialAccessTokenHash, when non-nil, gates POST /register: callers must
	// present the matching initial access token as a Bearer credential, or the
	// endpoint returns 401 and persists nothing (RFC 7591 §1.2, §3). Nil disables
	// the gate (open registration). The token is stored HASHED, never plaintext.
	initialAccessTokenHash []byte
	// registrationAuthorizationRequired makes an absent initial-access token
	// fail closed. Production enables this unconditionally; development may
	// deliberately leave registration open.
	registrationAuthorizationRequired bool
	// consents provides access to consent grants for the authenticated user.
	// May be nil in dev-scaffold mode; GetConsentGrants then returns 503.
	consents ConsentStore
	// sessionRevoker cascades consent revocation to active sessions with the RP.
	// May be nil (dev-scaffold mode); DeleteConsentGrant then skips the cascade.
	sessionRevoker SessionRevoker
	// consentAudit, when non-nil, appends consent-lifecycle events
	// (consent.revoked) to the user-visible audit trail. Emission is
	// best-effort — a nil recorder simply skips the trail.
	consentAudit ConsentAuditRecorder
	// auditTrail, when non-nil, backs the GET /audit-events endpoint.
	// Nil puts the endpoint into a 503 state.
	auditTrail *AuditTrailDeps
	// relays provides access to relay addresses for the authenticated user.
	// May be nil in dev-scaffold mode; relay endpoints then return 503.
	relays RelayStore
	// byoDomains provides access to BYO-domain management for the authenticated user.
	// May be nil in dev-scaffold mode; BYO-domain endpoints then return 503.
	byoDomains BYODomainStore
	// domainVerifier handles DNS TXT challenge verification and setup validation.
	// May be nil in dev-scaffold mode; verification endpoints then return 503.
	domainVerifier *relay.DomainVerifier
	// mtaDomain is the regional MTA domain for BYO-domain setup instructions.
	mtaDomain string
	// relayDomain is the regional relay domain for BYO-domain setup instructions.
	relayDomain string

	// recoveryCodes generates recovery codes for POST /recovery/codes. Nil puts
	// that endpoint into a 503 state.
	recoveryCodes RecoveryCodeGenerator
	// recoveryStore persists recovery code hashes for POST /recovery/codes. Nil
	// puts that endpoint into a 503 state.
	recoveryStore RecoveryCodeStore
	// recoveryVerifier consumes recovery codes (with lockout) for POST
	// /recovery/complete. Nil puts that endpoint into a 503 state.
	recoveryVerifier RecoveryVerifier
	// recoveryCeremonies bridges POST /recovery/begin and POST /recovery/complete.
	// Nil puts both endpoints into a 503 state.
	recoveryCeremonies RecoveryCeremonyStore
	// recoveryProtocol implements the browser-bound recovery lifecycle. It is
	// deliberately separate from the legacy recovery-code verifier so callers
	// cannot mint a signup session by proving one saved code.
	recoveryProtocol RecoveryProtocol
	ownerRecovery    *RegionalRecoveryProtocol
	// scopedSessions establishes the enrollment-only session on a successful
	// POST /recovery/complete. Nil skips the cookie (dev-scaffold mode).
	scopedSessions ScopedSessionIssuer
	// recoveryFactors lists a user's registered recovery factors (passkeys /
	// hardware keys) for GET /recovery/factors. Nil puts that endpoint into a
	// 503 state.
	recoveryFactors RecoveryFactorLister
	// recoveryAudit, when non-nil, appends recovery-lifecycle events
	// (auth.recovery_begin / _succeeded / _failed) to the user-visible audit
	// trail. Emission is best-effort — a nil logger simply skips the trail and a
	// write failure never fails the ceremony.
	recoveryAudit RecoveryAuditLogger
	// recoveryLimiter, when non-nil, gates the recovery endpoints. Nil disables
	// rate limiting.
	recoveryLimiter    RecoveryRateLimiter
	recoveryProxyToken string
	// recoveryRequirementClearer, when non-nil, backs POST /recovery/acknowledge:
	// it flips a user's recovery_required flag to false. Nil puts that endpoint
	// into a 503 state.
	recoveryRequirementClearer RecoveryRequirementClearer
	// recoveryStatus, when non-nil, backs PostRecoveryCodes' guard against
	// reissuing already-acknowledged recovery codes. Nil skips the guard
	// entirely (dev-scaffold mode / not wired).
	recoveryStatus RecoveryStatusChecker
	// recoverySessionRefresher, when non-nil, refreshes the caller's own
	// already-issued BFF session scope immediately after
	// recoveryRequirementClearer clears recovery_required, so the SAME cookie
	// passes RequireFullScope without a fresh sign-in. Nil skips the refresh
	// (POST /recovery/acknowledge still clears the DB flag).
	recoverySessionRefresher RecoverySessionRefresher
	// enrollmentCallerSource resolves the authenticated caller for endpoints
	// explicitly designed to run during BOTH full and enrollment-only session
	// scope (bff.RequireEnrollmentAllowed's contract) — today, only POST
	// /recovery/codes and POST /recovery/acknowledge via recoverySessionCaller.
	// Nil leaves those two endpoints reachable only by full-scope sessions.
	enrollmentCallerSource CallerSource
	enrollmentSessions     EnrollmentSessionStore

	// mfa, when non-nil, backs the /mfa/* endpoints (TOTP enrollment,
	// activation, step-up verification, recovery-code redemption, and factor
	// management). Nil puts those routes into a 503 state.
	mfa MFAService
	// mfaSessionStamper binds successful verification to the authenticated BFF
	// browser session. Nil makes verification fail closed.
	mfaSessionStamper MFASessionStamper
	// mfaEnrollmentGuard, when non-nil, is consulted by PostMFAEnroll before
	// starting a new TOTP enrollment, AND by PostMFAVerify/
	// PostMFAVerifyRecovery before spending the caller's TOTP/recovery code
	// (M3) — the same disqualifying-session predicate applies to both: a
	// session bff.RecordTOTPStepUp will never stamp should neither be able to
	// self-enroll a factor nor burn a real code trying to step up with one.
	// This is a defense-in-depth check, not the load-bearing one —
	// bff.RecordTOTPStepUp independently refuses to stamp a step-up for the
	// same disqualified sessions regardless of whether this guard ran, so a
	// nil guard here (an unwired/dev-scaffold instance) does not reopen M3;
	// it just means an ineligible session's code gets verified (and, for
	// recovery codes, burned) before the load-bearing check downstream
	// refuses to stamp it. Nil is therefore treated as "allow" rather than
	// fail-closed, unlike mfaSessionStamper.
	mfaEnrollmentGuard MFAEnrollmentGuard
	// compliance, when non-nil, backs the POST /compliance/export and POST
	// /compliance/erase endpoints. Nil puts those routes into a 503 state.
	compliance *ComplianceDeps

	// callerSource resolves the authenticated caller's user ID from the BFF
	// session context for every user-scoped endpoint. Injected by
	// WithCallerSource; a nil source causes user-scoped endpoints to return 401.
	callerSource CallerSource
	// abuseGate is configured only by the production composition root. It uses
	// shared Redis limiters and denies on missing/unavailable backend state.
	abuseGate *productionAbuseGate

	logger *slog.Logger
}

// New returns a Server with the dependencies required for enrollment and
// dynamic client registration. A nil logger falls back to slog.Default().
func New(enroller Enroller, sessions EnrollmentSessionStore, clientReg ClientRegistrationStore, registrationBaseURL string, logger *slog.Logger) (*Server, error) {
	if enroller == nil {
		return nil, errors.New("mgmtapi: enroller is required")
	}
	if sessions == nil {
		return nil, errors.New("mgmtapi: enrollment session store is required")
	}
	if clientReg == nil {
		return nil, errors.New("mgmtapi: client registration store is required")
	}
	if registrationBaseURL == "" {
		return nil, errors.New("mgmtapi: registration base URL is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{enroller: enroller, sessions: sessions, clientReg: clientReg, registrationBaseURL: registrationBaseURL, logger: logger}
	// A store that also implements the RFC 7592 management behaviour (the
	// production *clients.DBClientRegistrationStore does) transparently enables
	// the GET/PUT/DELETE /register/{client_id} routes.
	if mgmt, ok := clientReg.(ClientManagementStore); ok {
		s.clientMgmt = mgmt
	}
	return s, nil
}

// WithInitialAccessToken gates the RFC 7591 POST /register endpoint behind an
// initial access token (RFC 7591 §1.2, §3). When token is non-empty, callers
// must present it as a Bearer credential in the Authorization header or the
// endpoint returns 401 and persists nothing. An empty token leaves the gate
// open (anonymous registration). The token is stored HASHED and compared in
// constant time, so a configured value never lingers in plaintext. Returns s
// for chaining.
func (s *Server) WithInitialAccessToken(token string) *Server {
	if token != "" {
		s.initialAccessTokenHash = HashSecret(token)
	}
	return s
}

// RequireRegistrationAuthorization prevents anonymous dynamic registration
// even when an operator forgot to configure an initial-access token.
func (s *Server) RequireRegistrationAuthorization() *Server {
	s.registrationAuthorizationRequired = true
	return s
}

// WithConsentStore attaches the consent store for consent grant management.
// When set, GET /consent-grants returns the user's active grants. A nil store
// returns 503 Service Unavailable. Returns s for chaining.
func (s *Server) WithConsentStore(consents ConsentStore) *Server {
	s.consents = consents
	return s
}

// WithSessionRevoker attaches the session revoker used to cascade consent
// revocation to active refresh-token sessions. When set, DELETE
// /consent-grants/{client_id} also revokes the user's sessions with that RP.
// A nil revoker skips the cascade. Returns s for chaining.
func (s *Server) WithSessionRevoker(revoker SessionRevoker) *Server {
	s.sessionRevoker = revoker
	return s
}

// WithConsentAuditLog attaches the recorder that appends consent-lifecycle
// events (consent.revoked) to the user-visible audit trail. A nil recorder
// skips the trail; emission is always best-effort. Returns s for chaining.
func (s *Server) WithConsentAuditLog(recorder ConsentAuditRecorder) *Server {
	s.consentAudit = recorder
	return s
}

// WithAuditTrail wires the read-path dependencies for GET /audit-events.
// A nil deps leaves the endpoint in a 503 state. Returns s for chaining.
func (s *Server) WithAuditTrail(deps *AuditTrailDeps) *Server {
	s.auditTrail = deps
	return s
}

// WithRelayStore attaches the relay store for relay address management.
// When set, GET /relay-addresses returns the user's relay addresses and
// DELETE /relay-addresses/{relay_token} deactivates a relay (kill switch).
// A nil store returns 503 Service Unavailable. Returns s for chaining.
func (s *Server) WithRelayStore(relays RelayStore) *Server {
	s.relays = relays
	return s
}

// WithRelayDomain sets the regional relay domain used to format relay email
// addresses (e.g. "relay.eu.harbor.id"). This is used independently of the
// BYO-domain store — call this alongside WithRelayStore when relay address
// formatting is needed without BYO-domain management. Returns s for chaining.
func (s *Server) WithRelayDomain(relayDomain string) *Server {
	s.relayDomain = relayDomain
	return s
}

// WithBYODomainStore attaches the BYO-domain store and verifier for custom
// domain management. When set, the /byo-domains endpoints are available.
// A nil store returns 503 Service Unavailable. Returns s for chaining.
func (s *Server) WithBYODomainStore(store BYODomainStore, verifier *relay.DomainVerifier, mtaDomain, relayDomain string) *Server {
	s.byoDomains = store
	s.domainVerifier = verifier
	s.mtaDomain = mtaDomain
	s.relayDomain = relayDomain
	return s
}

// WithRecovery wires the recovery ceremony endpoints (POST /recovery/codes,
// /recovery/begin, /recovery/complete). codes+store back code generation,
// verifier backs code consumption with lockout, and ceremonies bridges
// begin→complete. Any nil dependency puts the affected endpoints into a 503
// state. Returns s for chaining.
func (s *Server) WithRecovery(codes RecoveryCodeGenerator, store RecoveryCodeStore, verifier RecoveryVerifier, ceremonies RecoveryCeremonyStore) *Server {
	s.recoveryCodes = codes
	s.recoveryStore = store
	s.recoveryVerifier = verifier
	s.recoveryCeremonies = ceremonies
	return s
}

// WithRecoveryProtocol attaches the transactional browser recovery flow.
func (s *Server) WithRecoveryProtocol(protocol RecoveryProtocol) *Server {
	s.recoveryProtocol = protocol
	return s
}

// WithOwnerRecovery attaches the region-local owner settings protocol.
func (s *Server) WithOwnerRecovery(protocol *RegionalRecoveryProtocol) *Server {
	s.ownerRecovery = protocol
	return s
}

// WithRecoveryProxyToken restricts the public regional recovery contract to
// calls forwarded by harbor-hot. Empty is retained for isolated unit tests.
func (s *Server) WithRecoveryProxyToken(token string) *Server {
	s.recoveryProxyToken = token
	return s
}

// WithScopedSessionIssuer attaches the issuer that establishes the scoped
// enrollment-only session on a successful POST /recovery/complete. A nil issuer
// skips the cookie. Returns s for chaining.
func (s *Server) WithScopedSessionIssuer(issuer ScopedSessionIssuer) *Server {
	s.scopedSessions = issuer
	return s
}

// WithRecoveryFactors attaches the lister that backs GET /recovery/factors,
// surfacing the user's registered passkeys / hardware keys as recovery factors.
// A nil lister puts that endpoint into a 503 state. Returns s for chaining.
func (s *Server) WithRecoveryFactors(lister RecoveryFactorLister) *Server {
	s.recoveryFactors = lister
	return s
}

// WithRecoveryAuditLog attaches the logger that appends recovery-lifecycle
// events to the user-visible audit trail (auth.recovery_begin / _succeeded /
// _failed). A nil logger skips the trail; emission is always best-effort and
// never fails the ceremony. Returns s for chaining.
func (s *Server) WithRecoveryAuditLog(logger RecoveryAuditLogger) *Server {
	s.recoveryAudit = logger
	return s
}

// WithRecoveryRateLimiter attaches a rate limiter for the recovery endpoints.
// A nil limiter disables rate limiting. Returns s for chaining.
func (s *Server) WithRecoveryRateLimiter(limiter RecoveryRateLimiter) *Server {
	s.recoveryLimiter = limiter
	return s
}

// WithRecoveryRequirementClearer attaches the clearer that backs POST
// /recovery/acknowledge. A nil clearer puts that endpoint into a 503 state.
// Returns s for chaining.
func (s *Server) WithRecoveryRequirementClearer(clearer RecoveryRequirementClearer) *Server {
	s.recoveryRequirementClearer = clearer
	return s
}

// WithRecoverySessionRefresher attaches the refresher that updates the
// caller's own BFF session scope immediately after POST /recovery/acknowledge
// clears recovery_required. A nil refresher skips the refresh. Returns s for
// chaining.
func (s *Server) WithRecoverySessionRefresher(refresher RecoverySessionRefresher) *Server {
	s.recoverySessionRefresher = refresher
	return s
}

// WithRecoveryStatusChecker attaches the checker PostRecoveryCodes uses to
// refuse reissuing recovery codes once the user already acknowledged a set
// (recovery_required cleared). A nil checker skips the guard. Returns s for
// chaining.
func (s *Server) WithRecoveryStatusChecker(checker RecoveryStatusChecker) *Server {
	s.recoveryStatus = checker
	return s
}

// WithEnrollmentCallerSource attaches the caller source used ONLY by
// recoverySessionCaller's fallback (POST /recovery/codes, POST
// /recovery/acknowledge) to resolve an enrollment-only session's caller.
// Every other user-scoped endpoint keeps using callerSource alone. A nil
// source leaves those two endpoints reachable only by full-scope sessions.
// Returns s for chaining.
func (s *Server) WithEnrollmentCallerSource(src CallerSource) *Server {
	s.enrollmentCallerSource = src
	return s
}

// WithEnrollmentSessionStore lets recovery acknowledgements distinguish the
// first-passkey signup handoff from the legacy recovery handoff. Recovery
// sessions must never clear the signup gate or promote themselves to a full
// BFF session.
func (s *Server) WithEnrollmentSessionStore(store EnrollmentSessionStore) *Server {
	s.enrollmentSessions = store
	return s
}

// WithMFA wires the TOTP second-factor endpoints (POST /mfa/enroll,
// /mfa/activate, /mfa/verify, /mfa/verify-recovery; GET /mfa/factors; DELETE
// /mfa/factors/{id}). A nil service puts those routes into a 503 state. Returns
// s for chaining.
func (s *Server) WithMFA(service MFAService) *Server {
	s.mfa = service
	return s
}

// WithMFAEnrollmentGuard wires the (optional, defense-in-depth) check
// PostMFAEnroll consults before starting a new TOTP enrollment, and
// PostMFAVerify/PostMFAVerifyRecovery consult before spending a TOTP/recovery
// code — see mfaEnrollmentGuard's doc comment for why a nil guard is safe.
// Returns s for chaining.
func (s *Server) WithMFAEnrollmentGuard(guard MFAEnrollmentGuard) *Server {
	s.mfaEnrollmentGuard = guard
	return s
}

func (s *Server) WithMFASessionStamper(stamper MFASessionStamper) *Server {
	s.mfaSessionStamper = stamper
	return s
}

// WithCompliance wires the DSAR compliance endpoints (POST /compliance/export
// and POST /compliance/erase). A nil deps puts both routes into a 503 state.
// Returns s for chaining.
func (s *Server) WithCompliance(deps *ComplianceDeps) *Server {
	s.compliance = deps
	return s
}

// Routes registers harbor-mgmt's cold-path routes on mux. It is additive: the
// caller owns the mux (typically httpserver.NewHealthMux) and its /healthz route.
func (s *Server) Routes(mux *http.ServeMux) {
	signupapi.HandlerFromMux(s, mux)
	mux.HandleFunc("POST /register", s.PostRegister)
	mux.HandleFunc("GET /register/{client_id}", s.GetRegister)
	mux.HandleFunc("PUT /register/{client_id}", s.PutRegister)
	mux.HandleFunc("DELETE /register/{client_id}", s.DeleteRegister)
	mux.HandleFunc("GET /consent-grants", s.GetConsentGrants)
	mux.HandleFunc("DELETE /consent-grants/{client_id}", s.DeleteConsentGrant)
	mux.HandleFunc("GET /audit-events", s.GetAuditEvents)
	mux.HandleFunc("GET /relay-addresses", s.GetRelayAddresses)
	mux.HandleFunc("DELETE /relay-addresses/{relay_token}", s.DeleteRelayAddress)
	mux.HandleFunc("POST /byo-domains", s.PostBYODomain)
	mux.HandleFunc("GET /byo-domains", s.GetBYODomains)
	mux.HandleFunc("POST /byo-domains/{domain}/verify", s.PostBYODomainVerify)
	mux.HandleFunc("GET /byo-domains/{domain}/dns-status", s.GetBYODomainDNSStatus)
	mux.HandleFunc("DELETE /byo-domains/{domain}", s.DeleteBYODomain)
	mux.HandleFunc("POST /recovery/codes", s.PostRecoveryCodes)
	mux.HandleFunc("POST /recovery/begin", s.PostLegacyRecoveryGone)
	mux.HandleFunc("POST /recovery/complete", s.PostLegacyRecoveryGone)
	mux.HandleFunc("POST /recovery/acknowledge", s.PostRecoveryAcknowledge)
	mux.HandleFunc("GET /security/recovery/state", s.GetOwnerRecoveryState)
	mux.HandleFunc("POST /security/recovery/contact", s.PostOwnerRecoveryContact)
	mux.HandleFunc("POST /security/recovery/contact/verify", s.PostOwnerRecoveryContactVerify)
	mux.HandleFunc("POST /security/recovery/owner/assertion/begin", s.PostOwnerRecoveryAssertionBegin)
	mux.HandleFunc("POST /security/recovery/owner/assertion/finish", s.PostOwnerRecoveryAssertionFinish)
	mux.HandleFunc("POST /security/recovery/authenticator/assertion/begin", s.PostRecoveryAuthenticatorAssertionBegin)
	mux.HandleFunc("POST /security/recovery/authenticator/assertion/finish", s.PostOwnerRecoveryAssertionFinish)
	mux.HandleFunc("POST /security/recovery/codes/assertion/begin", s.PostRecoveryCodesAssertionBegin)
	mux.HandleFunc("POST /security/recovery/codes/assertion/finish", s.PostOwnerRecoveryAssertionFinish)
	mux.HandleFunc("POST /security/recovery/codes/confirm", s.PostRecoveryCodesConfirm)
	mux.HandleFunc("GET /recovery/factors", s.ListCredentialsByUser)
	mux.HandleFunc("POST /mfa/enroll", s.PostMFAEnroll)
	mux.HandleFunc("POST /mfa/activate", s.PostMFAActivate)
	mux.HandleFunc("POST /mfa/verify", s.PostMFAVerify)
	mux.HandleFunc("POST /mfa/verify-recovery", s.PostMFAVerifyRecovery)
	mux.HandleFunc("GET /mfa/factors", s.GetMFAFactors)
	mux.HandleFunc("DELETE /mfa/factors/{id}", s.DeleteMFAFactor)
	mux.HandleFunc("POST /compliance/export", s.PostExport)
	mux.HandleFunc("POST /compliance/erase", s.PostErase)
}

// errorResponse is the JSON error envelope for the cold-path API. Messages are
// generic and PII-free (docs/DESIGN.md §6.5): they never disclose whether an
// account exists.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeError renders a JSON error envelope at the given status.
func (s *Server) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(errorResponse{Error: code, Message: message}); err != nil {
		s.logger.Warn("mgmtapi: failed to encode error response", "error", err)
	}
}

// WriteRateLimited writes a 429 Too Many Requests response and records the
// rejection as an AGGREGATE metric by endpoint and region. It is the single
// call site a rate-limiter (or edge middleware) uses so every 429 is metered
// consistently. Crucially it NEVER records a per-IP series — abuse visibility
// without PII (docs/plans/observability-metrics.md, docs/DESIGN.md §6.5). Pass
// an empty region.Region when the request region is not yet resolved.
func (s *Server) WriteRateLimited(w http.ResponseWriter, endpoint telemetry.EndpointName, reg region.Region) {
	recordRateLimited(endpoint, reg)
	s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
}

// writeJSON renders v as JSON at the given status.
func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// WriteHeader already sent — status cannot change. Almost always a client
		// disconnect, so Warn (not Error).
		s.logger.Warn("mgmtapi: failed to encode response", "error", err)
	}
}

// WithSignupRegion pins new account PII to this deployment.
func (s *Server) WithSignupRegion(reg string) *Server { s.signupRegion = reg; return s }
