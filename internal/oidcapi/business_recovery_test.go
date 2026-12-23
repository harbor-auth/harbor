package oidcapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/harbor-auth/harbor/internal/crypto"
	"github.com/harbor-auth/harbor/internal/gen/openapi"
	"github.com/harbor-auth/harbor/internal/oidc"
	oidctest "github.com/harbor-auth/harbor/internal/testsupport/oidc"
)

type businessRecoveryRequestRecorder struct{}

func (businessRecoveryRequestRecorder) RecordBusinessEligibility(context.Context, string, string, string, bool) (bool, error) {
	return false, nil
}
func (businessRecoveryRequestRecorder) RecordVersionedBusinessDecision(context.Context, string, string, string, string, bool, int64) (bool, error) {
	return false, nil
}
func (businessRecoveryRequestRecorder) BusinessApprovalExpired(context.Context, string, string, string) (bool, error) {
	return false, nil
}

func TestBusinessRecoveryEligibilityRequiresClientAuthentication(t *testing.T) {
	h := openapi.HandlerFromMux(New(Config{}), http.NewServeMux())
	req := httptest.NewRequest(http.MethodPost, "/business/recovery/eligibility", strings.NewReader("token=x&owner_eligible=true"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate challenge")
	}
}

func TestBusinessRecoveryTerminalInvalidationUsesGone(t *testing.T) {
	rec := httptest.NewRecorder()
	writeBusinessRecoveryGone(rec)
	if rec.Code != http.StatusGone {
		t.Fatalf("status=%d body=%s, want 410", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "already inactive") {
		t.Fatalf("terminal invalidation response is not described: %s", rec.Body.String())
	}
}

func TestBusinessRecoveryEligibilityHTTPBasicFormRequest(t *testing.T) {
	clients := oidctest.NewInMemoryClientRegistry()
	clients.Put(oidc.Client{ID: "business-client", TokenEndpointAuthMethod: "client_secret_basic", SecretHash: testSecretHash("business-secret")})
	signer, err := crypto.NewLocalSigner()
	if err != nil {
		t.Fatal(err)
	}
	grants := oidctest.NewInMemoryGrantStore()
	svc := oidctest.NewService(t, oidc.ServiceConfig{
		Clients:  clients,
		Grants:   grants,
		Issuer:   "https://eu.harbor.id",
		Codes:    oidctest.NewRedisAuthCodeStore(t),
		Tokens:   oidc.NewJWTIssuer(oidc.JWTIssuerConfig{Signer: signer}),
		Sessions: oidctest.NewStubSessionResolver("business-user"),
	})
	server := New(Config{Clients: clients, Grants: grants, Issuer: "https://eu.harbor.id", Service: svc, Signers: []crypto.Signer{signer}, BusinessClientID: "business-client", BusinessEligibility: businessRecoveryRequestRecorder{}})
	ts := httptest.NewServer(openapi.HandlerFromMux(server, http.NewServeMux()))
	t.Cleanup(ts.Close)
	form := url.Values{"token": {"invalid-local-access-token"}, "owner_eligible": {"true"}}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/business/recovery/eligibility", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("business-client", "business-secret")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /business/recovery/eligibility with valid Basic client and encoded form = %d, want 400 for invalid token", resp.StatusCode)
	}
}
