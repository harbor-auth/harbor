package bff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/harbor-auth/harbor/internal/clients"
	"github.com/harbor-auth/harbor/internal/oidc"
	"github.com/harbor-auth/harbor/web"
)

// --- fake store implementations ---

type fakeDashConsentStore struct {
	listCalledWith   []string
	grants           map[string][]oidc.Grant
	revokeCalledWith []string
}

func (f *fakeDashConsentStore) ListGrantsByUser(_ context.Context, userID string) ([]oidc.Grant, error) {
	f.listCalledWith = append(f.listCalledWith, userID)
	return f.grants[userID], nil
}

func (f *fakeDashConsentStore) RevokeGrantAndSessions(_ context.Context, id string) (bool, error) {
	f.revokeCalledWith = append(f.revokeCalledWith, id)
	return true, nil
}

type fakeDashSessionStore struct {
	listCalledWith        []string
	sessions              map[string][]oidc.RefreshSession
	revokeSessionCalls    []string
	revokeUserClientCalls []struct{ userID, clientID string }
}

func (f *fakeDashSessionStore) ListSessionsByUser(_ context.Context, userID string) ([]oidc.RefreshSession, error) {
	f.listCalledWith = append(f.listCalledWith, userID)
	return f.sessions[userID], nil
}

func (f *fakeDashSessionStore) RevokeSession(_ context.Context, id string) error {
	f.revokeSessionCalls = append(f.revokeSessionCalls, id)
	return nil
}

func (f *fakeDashSessionStore) RevokeSessionsByUserClient(_ context.Context, userID, clientID string) error {
	f.revokeUserClientCalls = append(f.revokeUserClientCalls, struct{ userID, clientID string }{userID, clientID})
	return nil
}

type fakeDashCredStore struct {
	listCalledWith []string
	creds          map[string][]clients.DashboardCredential
}

func (f *fakeDashCredStore) ListCredentialsByUser(_ context.Context, userID string) ([]clients.DashboardCredential, error) {
	f.listCalledWith = append(f.listCalledWith, userID)
	return f.creds[userID], nil
}

func (f *fakeDashCredStore) DeleteCredential(_ context.Context, _, _ string) error {
	return nil
}

// --- helpers ---

func newTestDashHandler(t *testing.T, consents DashboardConsentStore, sessions DashboardSessionStore, creds clients.DashboardCredentialStore, relay DashboardRelayStore) *DashboardHandler {
	t.Helper()
	tmpl, err := web.ParseDashboardTemplates()
	if err != nil {
		t.Fatalf("ParseDashboardTemplates: %v", err)
	}
	h, err := NewDashboardHandler(consents, sessions, creds, nil, relay, tmpl, nil)
	if err != nil {
		t.Fatalf("NewDashboardHandler: %v", err)
	}
	return h
}

func TestNewDashboardHandler_RejectsMissingRequiredCollaborators(t *testing.T) {
	tmpl, err := web.ParseDashboardTemplates()
	if err != nil {
		t.Fatalf("ParseDashboardTemplates: %v", err)
	}

	tests := []struct {
		name     string
		consents DashboardConsentStore
		sessions DashboardSessionStore
		creds    clients.DashboardCredentialStore
	}{
		{"consent store", nil, &fakeDashSessionStore{}, &fakeDashCredStore{}},
		{"session store", &fakeDashConsentStore{}, nil, &fakeDashCredStore{}},
		{"credential store", &fakeDashConsentStore{}, &fakeDashSessionStore{}, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewDashboardHandler(tt.consents, tt.sessions, tt.creds, nil, nil, tmpl, nil); err == nil {
				t.Fatalf("NewDashboardHandler accepted a nil %s", tt.name)
			}
		})
	}
}

// TestDashboard_NilDepsReturn503 retains the historical nil-dependency
// regression. Missing collaborators are now rejected earlier, at construction,
// instead of allowing a handler to survive until it can return a 503.
func TestDashboard_NilDepsReturn503(t *testing.T) {
	TestNewDashboardHandler_RejectsMissingRequiredCollaborators(t)
}

func TestDashboardSecurityRecoveryRequiresCallerAndRendersRecoveryChoices(t *testing.T) {
	h := newTestDashHandler(t, &fakeDashConsentStore{}, &fakeDashSessionStore{}, &fakeDashCredStore{}, nil)

	unauthenticated := httptest.NewRecorder()
	h.GetSecurityRecovery(unauthenticated, httptest.NewRequest(http.MethodGet, "/dashboard/security", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthenticated.Code)
	}

	rec := httptest.NewRecorder()
	h.GetSecurityRecovery(rec, authedCtxRequest(http.MethodGet, "/dashboard/security", "user-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated status = %d, want 200", rec.Code)
	}
	for _, want := range []string{"15 minutes", "two distinct verified email addresses", "Maybe later", "fresh passkey assertion", `id="backup-email" type="email"`, `id="verify-backup"`, `id="enable-two-email"`, `/security/recovery/contact/verify`, `/security/recovery/owner/assertion/finish`, "Sign in again to return to Harbor Cloud."} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("security page missing %q", want)
		}
	}
	if strings.Contains(rec.Body.String(), `href="/dashboard/security#business-title"`) {
		t.Fatal("business recovery still links back to itself")
	}
}

func TestRecoveryPageOffersAuthenticatorAfterReplacement(t *testing.T) {
	content, err := os.ReadFile("../../web/templates/recovery.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(content)
	for _, want := range []string{`id="post-recovery"`, "Add an authenticator app", "Maybe later", `return_to=%2Fsecurity%2Frecovery`} {
		if !strings.Contains(page, want) {
			t.Errorf("recovery page missing post-recovery action %q", want)
		}
	}
}

func TestDashboardSecurityRecoveryCanonicalRouteRequiresAuthentication(t *testing.T) {
	h := newTestDashHandler(t, &fakeDashConsentStore{}, &fakeDashSessionStore{}, &fakeDashCredStore{}, nil)
	mux := http.NewServeMux()
	h.Routes(mux)

	for _, tc := range []struct {
		name string
		ctx  func(*http.Request) *http.Request
		want int
	}{
		{name: "anonymous", ctx: func(r *http.Request) *http.Request { return r }, want: http.StatusUnauthorized},
		{name: "authenticated", ctx: func(r *http.Request) *http.Request { return r.WithContext(ContextWithUserID(r.Context(), "user-a")) }, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.ctx(httptest.NewRequest(http.MethodGet, "/security/recovery", nil))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("GET /security/recovery status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func authedCtxRequest(method, path, userID string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	return r.WithContext(ContextWithUserID(r.Context(), userID))
}

// --- tests ---

// TestDashboard_OwnDataOnly verifies that GetConnectedApps calls the consent
// store with the authenticated caller's user ID only, and that the response
// contains user A's data but never user B's data.
func TestDashboard_OwnDataOnly(t *testing.T) {
	consentStore := &fakeDashConsentStore{
		grants: map[string][]oidc.Grant{
			"user-a": {{ID: "grant-a", UserID: "user-a", ClientID: "app-a", CreatedAt: time.Now()}},
			"user-b": {{ID: "grant-b", UserID: "user-b", ClientID: "app-b", CreatedAt: time.Now()}},
		},
	}
	sessionStore := &fakeDashSessionStore{sessions: map[string][]oidc.RefreshSession{}}
	credStore := &fakeDashCredStore{creds: map[string][]clients.DashboardCredential{}}
	h := newTestDashHandler(t, consentStore, sessionStore, credStore, nil)

	rec := httptest.NewRecorder()
	r := authedCtxRequest(http.MethodGet, "/dashboard/apps", "user-a")
	h.GetConnectedApps(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	// Store was called exactly once with user-a's ID.
	if len(consentStore.listCalledWith) != 1 || consentStore.listCalledWith[0] != "user-a" {
		t.Errorf("consent.List called with %v, want [user-a]", consentStore.listCalledWith)
	}

	body := rec.Body.String()
	// user-b's data must not appear in user-a's response.
	if strings.Contains(body, "app-b") {
		t.Error("cross-user data leak: user-b's app appeared in user-a's response")
	}
	// user-a's data must appear.
	if !strings.Contains(body, "app-a") {
		t.Error("user-a's app missing from response")
	}
}

// TestDashboard_RevokeCascade verifies that PostRevokeApp uses the canonical
// store's atomic grant/session disconnect operation.
func TestDashboard_RevokeCascade(t *testing.T) {
	const grantID = "grant-xyz"
	const clientID = "rp-xyz"

	consentStore := &fakeDashConsentStore{
		grants: map[string][]oidc.Grant{
			"user-a": {{ID: grantID, UserID: "user-a", ClientID: clientID}},
		},
	}
	sessionStore := &fakeDashSessionStore{sessions: map[string][]oidc.RefreshSession{}}
	credStore := &fakeDashCredStore{}
	h := newTestDashHandler(t, consentStore, sessionStore, credStore, nil)

	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/dashboard/apps/"+grantID+"/revoke", nil)
	r.SetPathValue("grant_id", grantID)
	r = r.WithContext(ContextWithUserID(r.Context(), "user-a"))

	h.PostRevokeApp(rec, r)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303 SeeOther", rec.Code)
	}

	// Consent grant was revoked.
	if len(consentStore.revokeCalledWith) != 1 || consentStore.revokeCalledWith[0] != grantID {
		t.Errorf("Revoke called with %v, want [%s]", consentStore.revokeCalledWith, grantID)
	}

	// A separate session mutation would reopen the disconnect race.
	if len(sessionStore.revokeUserClientCalls) != 0 {
		t.Fatalf("separate RevokeSessionsByUserClient calls = %d, want 0", len(sessionStore.revokeUserClientCalls))
	}
}

// TestDashboard_RelayAbsentGraceful verifies that GetRelayToggles returns 200
// and renders the "relay not available" view rather than a 503 error when the
// relay store is nil (soft dependency — INVARIANT §4).
func TestDashboard_RelayAbsentGraceful(t *testing.T) {
	consentStore := &fakeDashConsentStore{grants: map[string][]oidc.Grant{}}
	sessionStore := &fakeDashSessionStore{sessions: map[string][]oidc.RefreshSession{}}
	credStore := &fakeDashCredStore{}
	// relay = nil → graceful absence.
	h := newTestDashHandler(t, consentStore, sessionStore, credStore, nil)

	rec := httptest.NewRecorder()
	r := authedCtxRequest(http.MethodGet, "/dashboard/relay", "user-a")
	h.GetRelayToggles(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (graceful absent, not 503)", rec.Code)
	}
	body := rec.Body.String()
	// The template renders the absent-state message when RelayAbsent is true.
	if !strings.Contains(body, "not available") && !strings.Contains(body, "unavailable") {
		t.Error("relay absent state not reflected in response body")
	}
}

// TestDashboard_XSSEscaping verifies that a client ID containing a raw HTML
// script tag is contextually escaped by html/template and does NOT appear as
// executable markup in the rendered output (INVARIANT §5).
func TestDashboard_XSSEscaping(t *testing.T) {
	const xssPayload = "<script>alert('xss')</script>"
	consentStore := &fakeDashConsentStore{
		grants: map[string][]oidc.Grant{
			"user-xss": {
				{
					ID:        "grant-xss",
					UserID:    "user-xss",
					ClientID:  xssPayload,
					CreatedAt: time.Now(),
				},
			},
		},
	}
	sessionStore := &fakeDashSessionStore{sessions: map[string][]oidc.RefreshSession{}}
	credStore := &fakeDashCredStore{}
	h := newTestDashHandler(t, consentStore, sessionStore, credStore, nil)

	rec := httptest.NewRecorder()
	r := authedCtxRequest(http.MethodGet, "/dashboard/apps", "user-xss")
	h.GetConnectedApps(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	// Raw script tag must never appear in the rendered output.
	if strings.Contains(body, "<script>") {
		t.Error("XSS: raw <script> present in output — html/template contextual escaping failed")
	}
	// The HTML-escaped form must be present, proving the data was rendered (not dropped).
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("XSS: expected HTML-escaped form not found in output; body snippet: %s",
			body[max(0, strings.Index(body, "grant")-50):min(len(body), strings.Index(body, "grant")+200)])
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestDashboardSecurityRecoveryReturnLinkUsesOnlyValidatedSessionReturnTo(t *testing.T) {
	sessions := NewInMemoryBFFSessionStore()
	if err := sessions.Create(context.Background(), BFFSessionRecord{RequestID: "sess-cloud", UserID: "user-a", SessionScope: SessionScopeFull, ReturnTo: "https://cloud.example/portal/start", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h := newTestDashHandler(t, &fakeDashConsentStore{}, &fakeDashSessionStore{}, &fakeDashCredStore{}, nil).WithSignupReturnTo(sessions, []string{"cloud.example"})
	rec := httptest.NewRecorder()
	h.GetSecurityRecovery(rec, fullScopeSignupRequestWithSession("/dashboard/security", "user-a", "sess-cloud"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="cloud-return" href="/signin?return_to=https%3A%2F%2Fcloud.example%2Fportal%2Fstart"`) {
		t.Fatalf("safe Cloud return link missing: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := sessions.Create(context.Background(), BFFSessionRecord{RequestID: "sess-evil", UserID: "user-a", SessionScope: SessionScopeFull, ReturnTo: "https://evil.example/steal", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewRecorder()
	h.GetSecurityRecovery(bad, fullScopeSignupRequestWithSession("/dashboard/security", "user-a", "sess-evil"))
	if strings.Contains(bad.Body.String(), "Return to Harbor Cloud") {
		t.Fatalf("unallowlisted return destination was rendered: %s", bad.Body.String())
	}
}

func TestDashboardSecurityRecoveryCloudFallbackWhenSessionHasNoReturnTo(t *testing.T) {
	sessions := NewInMemoryBFFSessionStore()
	if err := sessions.Create(context.Background(), BFFSessionRecord{RequestID: "sess-cloud-empty", UserID: "user-a", SessionScope: SessionScopeFull, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h := newTestDashHandler(t, &fakeDashConsentStore{}, &fakeDashSessionStore{}, &fakeDashCredStore{}, nil).
		WithSignupReturnTo(sessions, nil).
		WithCloudRecoveryReturnURL("https://cloud.example/portal/signin")
	req := fullScopeSignupRequestWithSession("/security/recovery?from_cloud=1", "user-a", "sess-cloud-empty")
	rec := httptest.NewRecorder()
	h.GetSecurityRecovery(rec, req)
	want := `id="cloud-return" href="/signin?return_to=https%3A%2F%2Fcloud.example%2Fportal%2Fsignin"`
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("trusted Cloud fallback missing without session ReturnTo: status=%d body=%s", rec.Code, rec.Body.String())
	}

	ordinary := httptest.NewRecorder()
	h.GetSecurityRecovery(ordinary, fullScopeSignupRequestWithSession("/security/recovery", "user-a", "sess-cloud-empty"))
	if strings.Contains(ordinary.Body.String(), "Return to Harbor Cloud") {
		t.Fatalf("Cloud fallback rendered without Cloud entry marker: %s", ordinary.Body.String())
	}

	invalid := newTestDashHandler(t, &fakeDashConsentStore{}, &fakeDashSessionStore{}, &fakeDashCredStore{}, nil).
		WithCloudRecoveryReturnURL("http://cloud.example/unsafe")
	bad := httptest.NewRecorder()
	invalid.GetSecurityRecovery(bad, fullScopeSignupRequestWithSession("/security/recovery?from_cloud=1", "user-a", "sess-cloud-empty"))
	if strings.Contains(bad.Body.String(), "Return to Harbor Cloud") {
		t.Fatalf("non-HTTPS Cloud return destination was rendered: %s", bad.Body.String())
	}
}
