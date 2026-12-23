package oidcapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/harbor-auth/harbor/internal/gen/openapi"
)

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
