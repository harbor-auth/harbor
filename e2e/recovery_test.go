//go:build e2e

// End-to-end tests for the full account-recovery ceremony (Wave 5 Gate 2,
// docs/DESIGN.md §11.1). These drive the cold-path harbor-mgmt binary AND
// inspect Postgres directly, because the recovery invariants are about
// persisted state: recovery_required starts true, survives a failed/absent
// recovery, and is cleared ONLY after a fresh passkey is enrolled during a
// recovery session.
//
// The whole ceremony is exercised as one story:
//
//  1. Enroll + register a first passkey (the "old device").
//  2. Generate single-use recovery codes.
//  3. "Lose" the device — start recovery with a claimed user id.
//  4. Recover with a code — obtain the scoped, enrollment-only session cookie.
//  5. Enroll a fresh passkey using that scoped session.
//  6. Verify recovery_required is cleared in the DB.
//  7. Verify the scoped session denies non-enrollment surfaces until cleared.
//
// They reuse the enrollment harness helpers (mgmtBaseURL, jarClient, openDB,
// enroll, registerPasskey, enrollRegion, envOr) from enrollment_test.go, are
// behind the `e2e` build tag (excluded from the default `go test ./...`), and
// SKIP gracefully whenever a prerequisite is missing (mgmt unreachable, DB not
// wired, or the recovery endpoints not yet composed on this stack) so they never
// block CI on an in-progress server.
//
// Run (example):
//
//	HARBOR_MGMT_E2E_BASE_URL=http://localhost:8081 \
//	HARBOR_E2E_DATABASE_URL=postgres://harbor:harbor@localhost:5432/harbor \
//	go test -tags e2e ./e2e/... -run Recovery
package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const (
	recoveryCodesPath    = "/recovery/codes"
	recoveryBeginPath    = "/recovery/begin"
	recoveryCompletePath = "/recovery/complete"
	recoveryFactorsPath  = "/recovery/factors"
	mfaVerifyPath        = "/mfa/verify"
)

// generateRecoveryCodes calls POST /recovery/codes and returns the plaintext
// codes. Identity is carried by the BFF session cookie in client.Jar (set
// during enroll + registerPasskey); no explicit user-id header is sent.
// It skips the test when the BFF cookie is absent, the endpoint is not wired
// (503), or the server is unreachable, so the harness stays CI-safe on an
// in-progress stack.
func generateRecoveryCodes(t *testing.T, client *http.Client) []string {
	t.Helper()

	// Skip gracefully when the BFF session cookie is absent from the jar —
	// without it the server will return 401 and the endpoint is not exercisable.
	if client.Jar != nil {
		u, err := url.Parse(mgmtBaseURL())
		if err == nil && len(client.Jar.Cookies(u)) == 0 {
			unavailable(t, "no BFF session cookie in jar — cookie-based auth not wired")
		}
	}

	req, err := http.NewRequest(http.MethodPost, mgmtBaseURL()+recoveryCodesPath, strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("build /recovery/codes request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Identity is carried by the BFF session cookie in client.Jar; no explicit
	// user-id header is sent.

	resp, err := client.Do(req)
	if err != nil {
		t.Skipf("POST /recovery/codes unreachable at %s: %v — skipping", mgmtBaseURL(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /recovery/codes response: %v", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		unavailable(t, "POST /recovery/codes = 401 (BFF session cookie not accepted)")
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		unavailable(t, "POST /recovery/codes = 503 (recovery not wired)")
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /recovery/codes = %d, want 201\n%s", resp.StatusCode, raw)
	}

	var body struct {
		Codes []string `json:"codes"`
		Count int      `json:"count"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode /recovery/codes response: %v\n%s", err, raw)
	}
	if len(body.Codes) == 0 {
		t.Fatalf("POST /recovery/codes returned no codes\n%s", raw)
	}
	if body.Count != len(body.Codes) {
		t.Errorf("recovery codes count = %d, want %d", body.Count, len(body.Codes))
	}
	return body.Codes
}

// beginRecovery calls POST /recovery/begin for the claimed userID and returns
// the opaque recovery_request_id. The caller is deliberately UNauthenticated —
// they have lost their passkey — so no user-id header is sent.
func beginRecovery(t *testing.T, client *http.Client, userID string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"user_id": userID, "method": "code"})
	if err != nil {
		t.Fatalf("marshal /recovery/begin body: %v", err)
	}
	resp, err := client.Post(mgmtBaseURL()+recoveryBeginPath, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Skipf("POST /recovery/begin unreachable: %v — skipping", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /recovery/begin response: %v", err)
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		unavailable(t, "POST /recovery/begin = 503 (recovery not wired)")
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /recovery/begin = %d, want 200\n%s", resp.StatusCode, raw)
	}
	var begin struct {
		RecoveryRequestID string `json:"recovery_request_id"`
		ExpiresIn         int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &begin); err != nil {
		t.Fatalf("decode /recovery/begin response: %v\n%s", err, raw)
	}
	if begin.RecoveryRequestID == "" {
		t.Fatalf("POST /recovery/begin returned no recovery_request_id\n%s", raw)
	}
	return begin.RecoveryRequestID
}

// completeRecovery calls POST /recovery/complete with the ceremony id and a
// code, returning the raw response so the caller can assert on status and the
// scoped-session cookie. The scoped cookie (when set) also lands in client.Jar.
func completeRecovery(t *testing.T, client *http.Client, requestID, code string) *http.Response {
	t.Helper()
	body, err := json.Marshal(map[string]string{"recovery_request_id": requestID, "code": code})
	if err != nil {
		t.Fatalf("marshal /recovery/complete body: %v", err)
	}
	resp, err := client.Post(mgmtBaseURL()+recoveryCompletePath, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Skipf("POST /recovery/complete unreachable: %v — skipping", err)
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		_ = resp.Body.Close()
		unavailable(t, "POST /recovery/complete = 503 (recovery not wired)")
	}
	return resp
}

// hasCookie reports whether resp set a cookie with the given name.
func hasCookie(resp *http.Response, name string) bool {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return true
		}
	}
	return false
}

// readRecoveryRequired reads users.recovery_required for userID. It skips when
// the column does not exist on this schema (recovery migration not applied) so
// the assertion never fails spuriously on an older DB.
func readRecoveryRequired(t *testing.T, conn *pgx.Conn, userID string) bool {
	t.Helper()
	var required bool
	if err := conn.QueryRow(context.Background(),
		"SELECT recovery_required FROM users WHERE id = $1", userID).Scan(&required); err != nil {
		t.Skipf("cannot read users.recovery_required (schema may predate recovery migration): %v — skipping", err)
	}
	return required
}

// --- Test: retired legacy recovery entry points -----------------------------

// TestRecoveryCeremonyEndToEnd preserves the legacy test entry point as an
// explicit retirement assertion. The positive browser-bound recovery journey,
// including proof, replacement, cancellation, and replay checks, is exercised
// against PostgreSQL/Redis and captured mail by
// TestRecoveryBrowserBoundEndToEndIntegration.
func TestRecoveryCeremonyEndToEnd(t *testing.T) {
	assertLegacyRecoveryEndpointRetired(t)
}

// --- Test: the legacy single-code reset is retired ---------------------------

// TestRecoveryCodeSingleUseEndToEnd preserves the old single-code reset
// regression case: the retired route cannot mint a ceremony or session. The
// new browser-bound one-time completion and replay behavior is exercised by
// TestRecoveryBrowserBoundEndToEndIntegration.
func TestRecoveryCodeSingleUseEndToEnd(t *testing.T) {
	assertLegacyRecoveryEndpointRetired(t)
}

func assertLegacyRecoveryEndpointRetired(t *testing.T) {
	t.Helper()
	client := jarClient(t)
	req, err := http.NewRequest(http.MethodPost, mgmtBaseURL()+recoveryBeginPath, strings.NewReader(`{"user_id":"legacy-account","method":"code"}`))
	if err != nil {
		t.Fatalf("build legacy recovery request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /recovery/begin unreachable: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read legacy recovery response: %v", err)
	}
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("POST /recovery/begin = %d, want 410\n%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "recovery_protocol_retired") {
		t.Fatalf("legacy recovery response does not identify retired protocol: %s", body)
	}
}

// --- Test: old invalid-code reset route is retired ---------------------------

// TestRecoveryInvalidCodeFailsClosed retains the old regression entry point
// and proves the retired route cannot issue a recovery ceremony. Invalid proof
// and replay rejection for the current browser-bound flow are covered by the
// regional end-to-end integration test.
func TestRecoveryInvalidCodeFailsClosed(t *testing.T) {
	assertLegacyRecoveryEndpointRetired(t)
}

// --- Test: the legacy scoped-session reset route is retired ------------------

// TestRecoveryScopedSessionDeniesNonEnrollment retains the prior regression
// entry point and verifies the retired reset endpoint cannot issue a scoped
// session. Current recovery returns no login session and requires a fresh
// ordinary passkey sign-in after replacement.
func TestRecoveryScopedSessionDeniesNonEnrollment(t *testing.T) {
	assertLegacyRecoveryEndpointRetired(t)
}

// TestMFAStepUpIsBoundToBrowserSession exercises the cross-session security
// property at the HTTP boundary: completing MFA in one cookie jar must not
// authorize an independent browser session for a sensitive management route.
func TestMFAStepUpIsBoundToBrowserSession(t *testing.T) {
	verifiedClient := jarClient(t)
	_, _ = enroll(t, verifiedClient)
	siblingClient := jarClient(t)
	_, _ = enroll(t, siblingClient)

	req, err := http.NewRequest(http.MethodPost, mgmtBaseURL()+mfaVerifyPath, strings.NewReader(`{"code":"123456"}`))
	if err != nil {
		t.Fatalf("build MFA verify request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := verifiedClient.Do(req)
	if err != nil {
		t.Skipf("POST /mfa/verify unreachable: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusBadRequest {
		t.Skipf("MFA factor/session wiring unavailable (status %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		t.Skipf("test TOTP is not configured on this stack (status %d)", resp.StatusCode)
	}

	// The independent session must still be challenged. The
	// factors route is a representative sensitive management surface.
	factorsReq, err := http.NewRequest(http.MethodGet, mgmtBaseURL()+recoveryFactorsPath, nil)
	if err != nil {
		t.Fatalf("build sensitive request: %v", err)
	}
	factorsResp, err := siblingClient.Do(factorsReq)
	if err != nil {
		t.Skipf("sensitive route unreachable: %v", err)
	}
	defer func() { _ = factorsResp.Body.Close() }()
	if factorsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("sibling session status = %d, want 403 step_up_required", factorsResp.StatusCode)
	}
}
