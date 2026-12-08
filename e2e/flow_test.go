//go:build e2e

// Foundation F8 — agent-runnable end-to-end OIDC flow test.
//
// This drives a LIVE harbor-hot through the composed authorize→token→JWKS flow
// and the §11.7 security negatives, catching the "unit-green but assembled-flow
// broken" class of bug that unit tests cannot. It is behind the `e2e` build tag
// so it is excluded from the default `go test ./...` (it needs a running server).
//
// Run:
//
//	docker compose -f e2e/docker-compose.yml up -d
//	HARBOR_E2E_BASE_URL=http://localhost:8080 go test -tags e2e ./e2e/...
//
// docker-compose migrates the real PostgreSQL schema and seeds the RP used
// below. Authentication follows the real Redis-backed BFF/WebAuthn path;
// bff_login_test.go drives that browser ceremony when a test needs an auth code.
package e2e

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/harbor-auth/harbor/internal/crypto"
)

const (
	defaultBaseURL   = "http://localhost:8080"
	defaultClientID  = "harbor-e2e"
	defaultRedirect  = "http://localhost:3000/callback"
	discoveryPath    = "/.well-known/openid-configuration"
	healthzPath      = "/healthz"
	authorizePath    = "/authorize"
	tokenPath        = "/token"
	e2eScope         = "openid"
	e2eScopeOffline  = "openid offline_access"
	minVerifierChars = 43
)

// e2eClientID() and e2eRedirectURI() identify the relying party these flows drive.
//
// They are overridable so the suite can be pointed at a real deployment, where
// the compose-stack's "harbor-e2e" client does not exist and /authorize
// answers 400 — which reads as "not BFF mode" and silently skips the passkey
// flow, the most valuable test here.
func e2eClientID() string {
	if v := strings.TrimSpace(os.Getenv("HARBOR_E2E_CLIENT_ID")); v != "" {
		return v
	}
	return defaultClientID
}

func e2eRedirectURI() string {
	if v := strings.TrimSpace(os.Getenv("HARBOR_E2E_REDIRECT_URI")); v != "" {
		return v
	}
	return defaultRedirect
}

func baseURL() string {
	if v := os.Getenv("HARBOR_E2E_BASE_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultBaseURL
}

// hotReplicaBURL returns the independently addressed second harbor-hot replica.
// Cross-replica runs set HARBOR_E2E_REPLICA_B_URL; ordinary single-process
// smoke runs intentionally fall back to replica A.
func hotReplicaBURL() string {
	if v := os.Getenv("HARBOR_E2E_REPLICA_B_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return baseURL()
}

// crossReplicaRequired identifies the release-gate profile. In this profile a
// missing durable dependency or replica endpoint is a failure, never a skip.
func crossReplicaRequired() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("HARBOR_E2E_CROSS_REPLICA")))
	return v == "1" || v == "true" || v == "yes"
}

func unavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if crossReplicaRequired() {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func TestCrossReplicaSecurityEnvironment(t *testing.T) {
	if !crossReplicaRequired() {
		t.Skip("HARBOR_E2E_CROSS_REPLICA not enabled")
	}
	for _, name := range []string{
		"HARBOR_E2E_REPLICA_B_URL",
		"HARBOR_MGMT_E2E_REPLICA_B_URL",
		"HARBOR_E2E_DATABASE_URL",
	} {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			t.Errorf("%s must be set for the cross-replica security gate", name)
		}
	}
}

// noRedirectClient captures 3xx responses instead of following them, so we can
// inspect the Location header (critical for the redirect_uri invariant).
func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// pkcePair returns a fresh (verifier, S256 challenge) pair per RFC 7636.
func pkcePair(t *testing.T) (verifier, challenge string) {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand: %v", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf) // 43 chars
	if len(verifier) < minVerifierChars {
		t.Fatalf("generated verifier too short: %d", len(verifier))
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func TestHealthz(t *testing.T) {
	resp, err := http.Get(baseURL() + healthzPath)
	if err != nil {
		t.Fatalf("GET %s: %v", healthzPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET %s = %d, want 200", healthzPath, resp.StatusCode)
	}
}

func TestDiscoveryDocument(t *testing.T) {
	resp, err := http.Get(baseURL() + discoveryPath)
	if err != nil {
		t.Fatalf("GET %s: %v", discoveryPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", discoveryPath, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading discovery doc body: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("discovery doc is not JSON: %v\n%s", err, body)
	}
	for _, key := range []string{"issuer", "authorization_endpoint", "token_endpoint"} {
		if s, ok := doc[key].(string); !ok || s == "" {
			t.Errorf("discovery doc missing/empty %q", key)
		}
	}
}

// authorize performs a GET /authorize with the given params and returns the raw
// response (no redirects followed). Uses the openid-only scope.
func authorize(t *testing.T, redirectURI, challenge, state string) *http.Response {
	t.Helper()
	return authorizeWithScope(t, redirectURI, challenge, state, e2eScope)
}

// authorizeWithScope is like authorize but lets the caller specify the scope
// string (e.g. "openid offline_access" to request a refresh token).
func authorizeWithScope(t *testing.T, redirectURI, challenge, state, scope string) *http.Response {
	t.Helper()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", e2eClientID())
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")

	resp, err := noRedirectClient().Get(baseURL() + authorizePath + "?" + q.Encode())
	if err != nil {
		t.Fatalf("GET %s: %v", authorizePath, err)
	}
	return resp
}

// postRefreshToken exchanges a refresh token at POST /token.
func postRefreshToken(t *testing.T, refreshToken string) *http.Response {
	return postRefreshTokenAt(t, baseURL(), refreshToken)
}

func postRefreshTokenAt(t *testing.T, endpoint, refreshToken string) *http.Response {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", e2eClientID())
	resp, err := http.Post(endpoint+tokenPath, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("POST %s (refresh_token): %v", tokenPath, err)
	}
	return resp
}

// assertNoStore fails the test unless the response carries both
// Cache-Control: no-store AND Pragma: no-cache (RFC 6749 §5.1;
// docs/DESIGN.md §11.7 — token responses must never be cached).
func assertNoStore(t *testing.T, resp *http.Response) {
	t.Helper()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if p := resp.Header.Get("Pragma"); p != "no-cache" {
		t.Fatalf("Pragma = %q, want no-cache (RFC 6749 §5.1)", p)
	}
}

// codeFromLocation extracts the `code` query param from a 302 Location, or "".
func codeFromLocation(t *testing.T, resp *http.Response) string {
	t.Helper()
	loc := resp.Header.Get("Location")
	if loc == "" {
		return ""
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("bad Location %q: %v", loc, err)
	}
	return u.Query().Get("code")
}

func TestAuthorizeTokenHappyPath(t *testing.T) {
	verifier, challenge := pkcePair(t)
	resp := authorize(t, e2eRedirectURI(), challenge, "state-happy")
	defer resp.Body.Close()

	// A fully authenticated browser returns to the registered redirect. A bare
	// HTTP client enters the real login flow, which is covered in bff_login_test.
	if resp.StatusCode != http.StatusFound {
		t.Logf("authorize returned %d (not 302); skipping token exchange", resp.StatusCode)
		if loc := resp.Header.Get("Location"); loc != "" && !strings.HasPrefix(loc, e2eRedirectURI()) {
			t.Errorf("non-302 authorize leaked a redirect to an unexpected Location: %q", loc)
		}
		return
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, e2eRedirectURI()) {
		t.Skipf("authorize entered the real login flow at %q", loc)
	}
	code := codeFromLocation(t, resp)
	if code == "" {
		t.Fatal("authorize 302 did not carry a code param")
	}

	// Exchange the code for tokens.
	tokenResp := postToken(t, code, verifier, e2eRedirectURI())
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(tokenResp.Body)
		if err != nil {
			t.Fatalf("POST %s = %d, want 200 (also failed reading body: %v)", tokenPath, tokenResp.StatusCode, err)
		}
		t.Fatalf("POST %s = %d, want 200\n%s", tokenPath, tokenResp.StatusCode, body)
	}
	var tok map[string]any
	body, err := io.ReadAll(tokenResp.Body)
	if err != nil {
		t.Fatalf("reading token response body: %v", err)
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("token response is not JSON: %v\n%s", err, body)
	}
	if tt, _ := tok["token_type"].(string); !strings.EqualFold(tt, "Bearer") {
		t.Errorf("token_type = %v, want Bearer", tok["token_type"])
	}
}

// postToken exchanges an authorization code at /token.
func postToken(t *testing.T, code, verifier, redirectURI string) *http.Response {
	return postTokenAt(t, baseURL(), code, verifier, redirectURI)
}

func postTokenAt(t *testing.T, endpoint, code, verifier, redirectURI string) *http.Response {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", e2eClientID())
	form.Set("code_verifier", verifier)

	resp, err := http.Post(endpoint+tokenPath, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("POST %s: %v", tokenPath, err)
	}
	return resp
}

// TestTokenWrongVerifierIsInvalidGrant enforces §11.7: a PKCE mismatch must be
// rejected as invalid_grant (400), never leaking which check failed.
func TestTokenWrongVerifierIsInvalidGrant(t *testing.T) {
	_, challenge := pkcePair(t)
	authResp := authorize(t, e2eRedirectURI(), challenge, "state-badpkce")
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		t.Skipf("authorize returned %d; cannot obtain a code for the negative test", authResp.StatusCode)
	}
	if loc := authResp.Header.Get("Location"); !strings.HasPrefix(loc, e2eRedirectURI()) {
		t.Skipf("authorize entered the real login flow at %q", loc)
	}
	code := codeFromLocation(t, authResp)
	if code == "" {
		t.Skip("no code from authorize; cannot run negative token test")
	}

	// Exchange with a DIFFERENT (wrong) verifier.
	wrongVerifier, _ := pkcePair(t)
	resp := postToken(t, code, wrongVerifier, e2eRedirectURI())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong-verifier /token = %d, want 400", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading wrong-verifier error body: %v", err)
	}
	var errBody map[string]any
	if err := json.Unmarshal(body, &errBody); err == nil {
		if ec, _ := errBody["error"].(string); ec != "invalid_grant" {
			t.Errorf("error = %q, want invalid_grant (must not leak which check failed)", ec)
		}
	} else {
		t.Logf("token error body not JSON (%s); status 400 already asserted", body)
	}
}

// TestAuthorizeTokenRefreshFlow exercises the full authorize → token → refresh
// rotation cycle end-to-end against the live harbor-hot server:
//
//  1. GET /authorize with offline_access scope → 302 with code.
//  2. POST /token (authorization_code) → access_token + refresh_token.
//  3. POST /token (refresh_token) → new access_token + rotated refresh_token.
//  4. The old refresh_token must be rejected with invalid_grant (rotation invariant,
//     docs/DESIGN.md §3.5 INV-REFRESH-ROTATION-SINGLE-USE).
//
// A bare HTTP client cannot complete the real passkey login, so this focused
// protocol test skips when /authorize hands off to the BFF login ceremony.
//
// Exercises: INV-REFRESH-ROTATION-SINGLE-USE, INV-REFRESH-OFFLINE-ACCESS-GATE
func TestAuthorizeTokenRefreshFlow(t *testing.T) {
	verifier, challenge := pkcePair(t)

	// Step 1: authorize with offline_access so /token will issue a refresh token.
	authResp := authorizeWithScope(t, e2eRedirectURI(), challenge, "state-refresh", e2eScopeOffline)
	defer authResp.Body.Close()

	if authResp.StatusCode != http.StatusFound {
		t.Skipf("authorize returned %d (not 302); skipping refresh flow", authResp.StatusCode)
	}
	if loc := authResp.Header.Get("Location"); !strings.HasPrefix(loc, e2eRedirectURI()) {
		t.Skipf("authorize entered the real login flow at %q", loc)
	}
	code := codeFromLocation(t, authResp)
	if code == "" {
		t.Skip("no code from authorize; cannot run refresh flow test")
	}

	// Step 2: exchange the authorization code → expect refresh_token in addition
	// to access_token (offline_access was consented).
	tokenResp := postToken(t, code, verifier, e2eRedirectURI())
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(tokenResp.Body)
		if readErr != nil {
			t.Fatalf("POST %s (authorization_code) = %d, want 200 (body read error: %v)", tokenPath, tokenResp.StatusCode, readErr)
		}
		t.Fatalf("POST %s (authorization_code) = %d, want 200\n%s", tokenPath, tokenResp.StatusCode, body)
	}
	assertNoStore(t, tokenResp)

	var tok1 struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"` // asserted below
		RefreshToken string `json:"refresh_token"`
	}
	body1, err := io.ReadAll(tokenResp.Body)
	if err != nil {
		t.Fatalf("read token response: %v", err)
	}
	if err := json.Unmarshal(body1, &tok1); err != nil {
		t.Fatalf("decode token response: %v\n%s", err, body1)
	}
	if tok1.AccessToken == "" {
		t.Fatal("token response missing access_token")
	}
	if !strings.EqualFold(tok1.TokenType, "Bearer") {
		t.Errorf("token_type = %q, want Bearer", tok1.TokenType)
	}
	if tok1.RefreshToken == "" {
		t.Fatalf("token response has no refresh_token despite offline_access (body: %s)", body1)
	}

	// Step 3: rotate — present the refresh_token to get new tokens.
	// Rotate on replica B and replay on replica A. With a second endpoint this
	// proves the refresh-family CAS and theft/reuse signal are shared rather than
	// process-local; a normal smoke run aliases B to A.
	refreshResp := postRefreshTokenAt(t, hotReplicaBURL(), tok1.RefreshToken)
	defer refreshResp.Body.Close()
	if refreshResp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(refreshResp.Body)
		if readErr != nil {
			t.Fatalf("POST %s (refresh_token) = %d, want 200 (body read error: %v)", tokenPath, refreshResp.StatusCode, readErr)
		}
		t.Fatalf("POST %s (refresh_token) = %d, want 200\n%s", tokenPath, refreshResp.StatusCode, body)
	}
	assertNoStore(t, refreshResp)

	var tok2 struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"` // asserted below
		RefreshToken string `json:"refresh_token"`
	}
	body2, err := io.ReadAll(refreshResp.Body)
	if err != nil {
		t.Fatalf("read refresh response: %v", err)
	}
	if err := json.Unmarshal(body2, &tok2); err != nil {
		t.Fatalf("decode refresh response: %v\n%s", err, body2)
	}
	if tok2.AccessToken == "" {
		t.Fatal("refresh response missing access_token")
	}
	if !strings.EqualFold(tok2.TokenType, "Bearer") {
		t.Errorf("refresh token_type = %q, want Bearer", tok2.TokenType)
	}
	if tok2.RefreshToken == "" {
		t.Fatal("refresh response missing new refresh_token (rotation required)")
	}
	if tok2.RefreshToken == tok1.RefreshToken {
		t.Fatal("rotated refresh_token must differ from the original (INV-REFRESH-ROTATION-SINGLE-USE)")
	}

	// Step 4: replay the OLD refresh_token — it must be rejected (single-use
	// rotation invariant, docs/DESIGN.md §3.5).
	replayResp := postRefreshToken(t, tok1.RefreshToken)
	defer replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("old refresh_token reuse = %d, want 400 (INV-REFRESH-ROTATION-SINGLE-USE)", replayResp.StatusCode)
	}
	assertNoStore(t, replayResp)
	var errBody map[string]any
	replayBytes, err := io.ReadAll(replayResp.Body)
	if err == nil {
		if jsonErr := json.Unmarshal(replayBytes, &errBody); jsonErr == nil {
			if ec, _ := errBody["error"].(string); ec != "invalid_grant" {
				t.Errorf("old refresh_token error = %q, want invalid_grant (must not leak which check failed)", ec)
			}
		} else {
			t.Logf("replay error body not JSON (%s); status 400 already asserted", replayBytes)
		}
	}
}

// TestRefreshInvalidTokenIsInvalidGrant verifies that presenting a well-formed
// but unrecognised refresh token is rejected with 400 invalid_grant — the server
// must not leak whether the token was expired, revoked, or simply unknown.
//
// Exercises: INV-REFRESH-ROTATION-INVALIDATES-OLD (negative path)
func TestRefreshInvalidTokenIsInvalidGrant(t *testing.T) {
	const bogus = "not-a-real-refresh-token"
	resp := postRefreshToken(t, bogus)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bogus refresh_token = %d, want 400", resp.StatusCode)
	}
	assertNoStore(t, resp)
	var errBody map[string]any
	body, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		if err := json.Unmarshal(body, &errBody); err == nil {
			if ec, _ := errBody["error"].(string); ec != "invalid_grant" {
				t.Errorf("bogus refresh_token error = %q, want invalid_grant", ec)
			}
		} else {
			t.Logf("bogus refresh error body not JSON (%s); status 400 already asserted", body)
		}
	}
}

// TestJWKSSignatureVerification is a cryptographic end-to-end gate: it runs the
// full PKCE authorize→token flow against the live server, fetches the public key
// from /jwks.json, and verifies that both the id_token and access_token carry a
// valid signature produced by the configured JWS algorithm, using
// the exact key advertised in JWKS. This catches the class of bug where tokens
// are structurally correct but unsigned or signed with an unrelated key.
//
//harbor:invariant INV-JWKS-KID-MATCH
func TestJWKSSignatureVerification(t *testing.T) {
	// Step 1: full PKCE authorize → code → token.
	verifier, challenge := pkcePair(t)
	authResp := authorize(t, e2eRedirectURI(), challenge, "state-jwks-verify")
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		t.Skipf("authorize returned %d (not 302); skipping JWKS sig verification", authResp.StatusCode)
	}
	if loc := authResp.Header.Get("Location"); !strings.HasPrefix(loc, e2eRedirectURI()) {
		t.Skipf("authorize entered the real login flow at %q", loc)
	}
	code := codeFromLocation(t, authResp)
	if code == "" {
		t.Skip("no code from authorize; cannot run JWKS sig verification")
	}
	tokenResp := postToken(t, code, verifier, e2eRedirectURI())
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(tokenResp.Body)
		if readErr != nil {
			t.Fatalf("POST %s = %d, want 200 (body read error: %v)", tokenPath, tokenResp.StatusCode, readErr)
		}
		t.Fatalf("POST %s = %d, want 200\n%s", tokenPath, tokenResp.StatusCode, body)
	}
	body, err := io.ReadAll(tokenResp.Body)
	if err != nil {
		t.Fatalf("read token response: %v", err)
	}
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("unmarshal token response: %v — body: %s", err, body)
	}
	if tok.IDToken == "" || tok.AccessToken == "" {
		t.Fatalf("token response missing id_token or access_token: %s", body)
	}

	verifyTokensAgainstJWKS(t, tok.IDToken, tok.AccessToken)
}

func verifyTokensAgainstJWKS(t *testing.T, idToken, accessToken string) {
	t.Helper()
	keys := readSigningJWKS(t)
	for name, rawToken := range map[string]string{"id_token": idToken, "access_token": accessToken} {
		parts := strings.Split(rawToken, ".")
		verify := tokenSignatureVerifier(t, parts, keys)
		if !verify([]byte(parts[0] + "." + parts[1])) {
			t.Fatalf("%s: token does not verify against its JWKS key", name)
		}
	}
}

func readSigningJWKS(t *testing.T) []crypto.JWK {
	t.Helper()
	response, err := http.Get(baseURL() + "/jwks.json")
	if err != nil {
		t.Fatalf("GET /jwks.json: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /jwks.json = %d, want 200", response.StatusCode)
	}
	var jwks struct {
		Keys []crypto.JWK `json:"keys"`
	}
	if err := json.NewDecoder(response.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatal("/jwks.json returned no keys")
	}
	return jwks.Keys
}

func tokenSignatureVerifier(t *testing.T, parts []string, keys []crypto.JWK) func([]byte) bool {
	t.Helper()
	if len(parts) != 3 {
		t.Fatalf("expected a 3-part compact JWT, got %d parts", len(parts))
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(header, &h); err != nil {
		t.Fatalf("parse JWT header: %v", err)
	}
	if expected := envOr("HARBOR_E2E_SIGNING_ALGORITHM", crypto.SigningES256); h.Alg != expected {
		t.Fatalf("JWT alg = %q, want %q", h.Alg, expected)
	}
	if h.Kid == "" {
		t.Fatal("JWT has no kid")
	}
	var jwk *crypto.JWK
	for i := range keys {
		if keys[i].Kid == h.Kid {
			if jwk != nil {
				t.Fatalf("duplicate key for kid %q", h.Kid)
			}
			jwk = &keys[i]
		}
	}
	if jwk == nil || jwk.Alg != h.Alg || jwk.Use != "sig" {
		t.Fatalf("kid %q has no matching signing key for %q", h.Kid, h.Alg)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	key, err := jwk.SigningPublicKey()
	if err != nil {
		t.Fatalf("parse signing JWK: %v", err)
	}
	switch publicKey := key.(type) {
	case *ecdsa.PublicKey:
		if len(jwk.X) != 43 || len(jwk.Y) != 43 || len(signature) != 64 {
			t.Fatal("ES256 needs 32-byte coordinates and a 64-byte signature")
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		return func(input []byte) bool {
			digest := sha256.Sum256(input)
			return ecdsa.Verify(publicKey, digest[:], r, s)
		}
	case *mldsa.PublicKey:
		return func(input []byte) bool {
			return mldsa.Verify(publicKey, input, signature, nil) == nil
		}
	default:
		t.Fatalf("unsupported public key type %T", key)
		return nil
	}
}

// TestJWKSSignatureTamperDetection is the negative companion to
// TestJWKSSignatureVerification: it mutates a single byte in the id_token
// payload and checks that signature verification fails. This confirms that the
// verification logic actually catches forged/corrupted tokens and is not a no-op
// that always returns true.
//
//harbor:invariant INV-JWKS-KID-MATCH
func TestJWKSSignatureTamperDetection(t *testing.T) {
	// Obtain a real id_token via the full PKCE flow.
	verifier, challenge := pkcePair(t)
	authResp := authorize(t, e2eRedirectURI(), challenge, "state-tamper")
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		t.Skipf("authorize returned %d (not 302); skipping tamper test", authResp.StatusCode)
	}
	if loc := authResp.Header.Get("Location"); !strings.HasPrefix(loc, e2eRedirectURI()) {
		t.Skipf("authorize entered the real login flow at %q", loc)
	}
	code := codeFromLocation(t, authResp)
	if code == "" {
		t.Skip("no code from authorize; cannot run tamper test")
	}
	tokenResp := postToken(t, code, verifier, e2eRedirectURI())
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(tokenResp.Body)
		if readErr != nil {
			t.Fatalf("POST %s = %d, want 200 (body read error: %v)", tokenPath, tokenResp.StatusCode, readErr)
		}
		t.Fatalf("POST %s = %d, want 200\n%s", tokenPath, tokenResp.StatusCode, body)
	}
	body, err := io.ReadAll(tokenResp.Body)
	if err != nil {
		t.Fatalf("read token response: %v", err)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("unmarshal token response: %v — body: %s", err, body)
	}
	if tok.IDToken == "" {
		t.Fatalf("token response missing id_token: %s", body)
	}

	parts := strings.Split(tok.IDToken, ".")
	verify := tokenSignatureVerifier(t, parts, readSigningJWKS(t))
	if !verify([]byte(parts[0] + "." + parts[1])) {
		t.Fatal("the original token signature must verify before the tamper test")
	}

	// Decode the payload, flip one byte, and re-encode it.
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if len(payloadBytes) == 0 {
		t.Fatal("decoded payload is empty")
	}
	payloadBytes[0] ^= 0xFF // flip all bits in the first byte
	tamperedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)

	// Verify that the tampered signing input (header.tamperedPayload) does NOT
	// validate against the original signature and public key.
	if verify([]byte(parts[0] + "." + tamperedPayload)) {
		t.Fatal("signature verification accepted a tampered payload")
	}
}

// TestAuthorizeUnregisteredRedirectRejected enforces the exact-match redirect
// invariant (§11.7): an unregistered redirect_uri must NEVER receive a redirect.
func TestAuthorizeUnregisteredRedirectRejected(t *testing.T) {
	const attacker = "https://attacker.example/steal"
	_, challenge := pkcePair(t)
	resp := authorize(t, attacker, challenge, "state-evil")
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound {
		if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, attacker) {
			t.Fatalf("authorize redirected to the UNREGISTERED redirect_uri %q — must reject exactly", loc)
		}
	}
	// A non-redirect error status (typically 400) is the correct behavior: the
	// error is shown locally, never bounced to the unvalidated URI.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		t.Errorf("authorize with bad redirect_uri returned %d — expected a client error, not success", resp.StatusCode)
	}
}
