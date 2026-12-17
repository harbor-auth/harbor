package oidcapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/harbor-auth/harbor/internal/gen/openapi"
)

func TestRecoveryOperationsForwardToRegionalHandler(t *testing.T) {
	var gotPath string
	server := New(Config{RecoveryHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusAccepted)
	})})
	handler := openapi.HandlerFromMux(server, http.NewServeMux())
	for _, path := range []string{
		"/recovery/start",
		"/recovery/status",
		"/recovery/cancel-confirmation?token=opaque",
		"/recovery/proof",
		"/recovery/replacement/begin",
		"/recovery/replacement/finish",
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if path == "/recovery/status" || path == "/recovery/cancel-confirmation?token=opaque" {
			req.Method = http.MethodGet
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Errorf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if gotPath != req.URL.Path {
			t.Errorf("forwarded path=%q want %q", gotPath, req.URL.Path)
		}
	}
}

func TestRegionalRecoveryProxyInjectsOnlyConfiguredCredential(t *testing.T) {
	var got string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Harbor-Recovery-Proxy")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	proxy, err := NewRegionalRecoveryProxy(backend.URL, "regional-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/recovery/proof", strings.NewReader("{}"))
	req.Header.Set("X-Harbor-Recovery-Proxy", "attacker-value")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || got != "regional-secret-value" {
		t.Fatalf("status=%d forwarded credential=%q", rec.Code, got)
	}
}

func TestRecoveryOperationsFailClosedWithoutRegionalHandler(t *testing.T) {
	server := New(Config{})
	handler := openapi.HandlerFromMux(server, http.NewServeMux())
	req := httptest.NewRequest(http.MethodPost, "/recovery/start", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s, want 503", rec.Code, rec.Body.String())
	}
}
