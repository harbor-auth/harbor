package mgmtapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const (
	RecoveryBrowserCookieName = "__Host-harbor-recovery"
	recoveryRequestTTL        = 30 * time.Minute
	maxRecoveryProtocolBody   = 4 * 1024
)

// RecoveryPublicStatus is intentionally account-agnostic. The implementation
// must return the same shape for unknown, ineligible, expired and active
// requests so status cannot become an account-enumeration endpoint.
type RecoveryPublicStatus struct {
	State     string     `json:"state"`
	WaitUntil *time.Time `json:"wait_until,omitempty"`
}

// RecoveryProofSubmission carries every proof submitted in a single request.
// The service validates the policy and consumes all proofs atomically.
type RecoveryProofSubmission struct {
	Proofs []RecoveryProof `json:"proofs"`
}

type RecoveryProof struct {
	Method string `json:"method"`
	Code   string `json:"code"`
}

// RecoveryProtocol is the policy and persistence boundary for the public
// browser flow. browserHash is SHA-256 of the opaque HttpOnly cookie. Methods
// must fail closed on region, policy, account or storage errors and must not
// disclose whether an account or recovery method exists.
type RecoveryProtocol interface {
	Start(ctx context.Context, region, browserHash, accountEmail, recoveryEmail, deliveryMode string) error
	Status(ctx context.Context, region, browserHash string) (RecoveryPublicStatus, error)
	ConfirmCancellation(ctx context.Context, region, confirmationToken string) error
	VerifyProofs(ctx context.Context, region, browserHash string, proof RecoveryProofSubmission) error
	BeginReplacement(ctx context.Context, region, browserHash string) (json.RawMessage, error)
	FinishReplacement(ctx context.Context, region, browserHash string, body []byte) error
}

type recoveryStartRequest struct {
	Email         string `json:"email"`
	RecoveryEmail string `json:"recovery_email,omitempty"`
	DeliveryMode  string `json:"delivery_mode,omitempty"`
}

type recoveryCancelRequest struct {
	ConfirmationToken string `json:"confirmation_token"`
}

// NewRecoveryOperationsHandler exposes the browser recovery contract for the
// hot OIDC server. It uses the same handlers and protocol instance as
// harbor-mgmt so requests stay bound to the configured home region.
func NewRecoveryOperationsHandler(protocol RecoveryProtocol, region string, logger *slog.Logger, proxyToken string) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{recoveryProtocol: protocol, signupRegion: region, logger: logger, recoveryProxyToken: proxyToken}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /recovery/start", s.PostRecoveryStart)
	mux.HandleFunc("GET /recovery/status", s.GetRecoveryStatus)
	mux.HandleFunc("GET /recovery/cancel-confirmation", s.GetRecoveryCancelConfirmation)
	mux.HandleFunc("POST /recovery/cancel-confirmation", s.PostRecoveryCancelConfirmation)
	mux.HandleFunc("POST /recovery/proof", s.PostRecoveryProof)
	mux.HandleFunc("POST /recovery/replacement/begin", s.PostRecoveryReplacementBegin)
	mux.HandleFunc("POST /recovery/replacement/finish", s.PostRecoveryReplacementFinish)
	return mux
}

func (s *Server) PostRecoveryStart(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	if !s.allowRecoveryMutation(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryProtocolBody)
	var req recoveryStartRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil || strings.TrimSpace(req.Email) == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "email is required")
		return
	}
	secret, err := newRecoveryBrowserSecret()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "server_error", "could not start recovery")
		return
	}
	hash := recoveryBrowserHash(secret)
	if req.DeliveryMode != "" && req.DeliveryMode != "delayed_email" && req.DeliveryMode != "immediate_mixed" && req.DeliveryMode != "immediate_local" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid recovery option")
		return
	}
	if err := s.recoveryProtocol.Start(r.Context(), s.recoveryRegion(r), hash, strings.TrimSpace(req.Email), strings.TrimSpace(req.RecoveryEmail), req.DeliveryMode); err != nil {
		s.logger.WarnContext(r.Context(), "mgmtapi: recovery start unavailable")
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery could not be started")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: RecoveryBrowserCookieName, Value: secret, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(recoveryRequestTTL.Seconds())})
	s.writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (s *Server) GetRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	status := RecoveryPublicStatus{State: "unavailable"}
	if hash, ok := recoveryBrowserHashFromRequest(r); ok {
		if got, err := s.recoveryProtocol.Status(r.Context(), s.recoveryRegion(r), hash); err == nil {
			status = got
		}
	}
	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) PostRecoveryCancelConfirmation(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	if !s.allowRecoveryMutation(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryProtocolBody)
	var req recoveryCancelRequest
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if r.ParseForm() == nil {
			req.ConfirmationToken = r.Form.Get("confirmation_token")
		}
	} else if json.NewDecoder(r.Body).Decode(&req) != nil {
		req.ConfirmationToken = ""
	}
	if req.ConfirmationToken == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "confirmation token is required")
		return
	}
	if s.recoveryLimiter != nil && !s.recoveryLimiter.Allow("cancel:"+recoveryBrowserHash(req.ConfirmationToken)) {
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	if err := s.recoveryProtocol.ConfirmCancellation(r.Context(), s.recoveryRegion(r), req.ConfirmationToken); err != nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery could not be canceled")
		return
	}
	s.writeJSON(w, http.StatusAccepted, map[string]string{"status": "processed"})
}

func (s *Server) GetRecoveryCancelConfirmation(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	token := r.URL.Query().Get("token")
	if token == "" || len(token) > 128 {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "confirmation token is required")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	const page = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Cancel Harbor recovery</title></head>
<body>
<main>
  <h1>Cancel this recovery request?</h1>
  <p>Confirming will stop this request. Opening this page has not changed your account.</p>
  <form id="cancel-form" method="post" action="/recovery/cancel-confirmation">
    <input type="hidden" name="confirmation_token" value="{{.}}">
    <button id="cancel-button" type="submit">Cancel recovery</button>
  </form>
  <p id="cancel-status" aria-live="polite"></p>
</main>
<script>
(function () {
  "use strict";
  var form = document.getElementById("cancel-form");
  var button = document.getElementById("cancel-button");
  var status = document.getElementById("cancel-status");
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    button.disabled = true;
    status.textContent = "";
    fetch(form.action, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams(new FormData(form))
    }).then(function (response) {
      if (response.status !== 202) {
        throw new Error("cancel");
      }
      return response.json();
    }).then(function (result) {
      if (!result || result.status !== "processed") {
        throw new Error("cancel");
      }
      status.setAttribute("role", "status");
      status.textContent = "Recovery canceled. Your passkey was not changed.";
    }).catch(function () {
      status.setAttribute("role", "alert");
      status.textContent = "We couldn’t cancel this request. It may have expired or already been used.";
      button.disabled = false;
    });
  });
})();
</script>
</body>
</html>`
	if err := template.Must(template.New("recovery-cancel").Parse(page)).Execute(w, token); err != nil {
		return
	}
}

func (s *Server) PostRecoveryProof(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	if !s.allowRecoveryMutation(w, r) {
		return
	}
	hash, ok := recoveryBrowserHashFromRequest(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery could not be completed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryProtocolBody)
	var proof RecoveryProofSubmission
	if json.NewDecoder(r.Body).Decode(&proof) != nil || !recoveryProofPresent(proof) {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "recovery proof is required")
		return
	}
	if s.recoveryLimiter != nil && !s.recoveryLimiter.Allow("proof:"+hash) {
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	if err := s.recoveryProtocol.VerifyProofs(r.Context(), s.recoveryRegion(r), hash, proof); err != nil {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery could not be completed")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "verified"})
}

func (s *Server) PostRecoveryReplacementBegin(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	if !s.allowRecoveryMutation(w, r) {
		return
	}
	hash, ok := recoveryBrowserHashFromRequest(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery request is unavailable")
		return
	}
	options, err := s.recoveryProtocol.BeginReplacement(r.Context(), s.recoveryRegion(r), hash)
	if err != nil || !json.Valid(options) {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery request is unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(options)
}

func (s *Server) PostRecoveryReplacementFinish(w http.ResponseWriter, r *http.Request) {
	noRecoveryCache(w)
	if !s.allowRecoveryProxy(w, r) {
		return
	}
	if s.recoveryProtocol == nil {
		s.writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery service not configured")
		return
	}
	if !s.allowRecoveryMutation(w, r) {
		return
	}
	hash, ok := recoveryBrowserHashFromRequest(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery request is unavailable")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRecoveryProtocolBody))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "invalid registration response")
		return
	}
	if err := s.recoveryProtocol.FinishReplacement(r.Context(), s.recoveryRegion(r), hash, body); err != nil {
		s.writeError(w, http.StatusUnauthorized, "recovery_failed", "recovery request is unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: RecoveryBrowserCookieName, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "complete", "next": "/signin"})
}

func (s *Server) allowRecoveryProxy(w http.ResponseWriter, r *http.Request) bool {
	if s.recoveryProxyToken == "" {
		return true
	}
	got := r.Header.Get("X-Harbor-Recovery-Proxy")
	if len(got) != len(s.recoveryProxyToken) || subtle.ConstantTimeCompare([]byte(got), []byte(s.recoveryProxyToken)) != 1 {
		s.writeError(w, http.StatusForbidden, "invalid_request", "recovery request is unavailable")
		return false
	}
	return true
}

func noRecoveryCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (s *Server) allowRecoveryMutation(w http.ResponseWriter, r *http.Request) bool {
	if s.rejectAbuse(w, r, "recovery") {
		return false
	}
	if err := checkPreSessionOrigin(r); err != nil {
		s.writeError(w, http.StatusForbidden, "invalid_origin", "request origin could not be verified")
		return false
	}
	if origin := r.Header.Get("Origin"); origin == "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		s.writeError(w, http.StatusForbidden, "invalid_origin", "request origin could not be verified")
		return false
	}
	return true
}

func newRecoveryBrowserSecret() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func recoveryBrowserHash(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func recoveryBrowserHashFromRequest(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(RecoveryBrowserCookieName)
	if err != nil || cookie.Value == "" || len(cookie.Value) > 128 {
		return "", false
	}
	return recoveryBrowserHash(cookie.Value), true
}

func recoveryProofPresent(proof RecoveryProofSubmission) bool {
	if len(proof.Proofs) == 0 || len(proof.Proofs) > 2 {
		return false
	}
	for _, item := range proof.Proofs {
		if item.Code == "" || (item.Method != "email" && item.Method != "totp" && item.Method != "recovery_code") {
			return false
		}
	}
	if len(proof.Proofs) == 2 && strings.EqualFold(normalizeRecoverySubmittedCode(proof.Proofs[0].Code), normalizeRecoverySubmittedCode(proof.Proofs[1].Code)) {
		return false
	}
	return true
}

func normalizeRecoverySubmittedCode(code string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(code), "-", ""), " ", "")
}
