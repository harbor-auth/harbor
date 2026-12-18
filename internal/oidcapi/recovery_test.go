package oidcapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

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
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Harbor-Recovery-Proxy")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	proxy, err := NewRegionalRecoveryProxy(backend.URL, "regional-secret-value", writeTestCA(t, backend.Certificate()))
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

func writeTestCA(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeUnrelatedTestCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "unrelated test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/unrelated-ca.pem"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRegionalRecoveryProxyRequiresSecureValidConfiguration(t *testing.T) {
	for _, rawURL := range []string{"", "http://management.example", "ftp://management.example", "https:///missing-host", "https://user@management.example", "https://management.example?x=1", "https://management.example#fragment"} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := NewRegionalRecoveryProxy(rawURL, "regional-secret-value", "/unused"); err == nil {
				t.Fatalf("accepted URL %q", rawURL)
			}
		})
	}
	if _, err := NewRegionalRecoveryProxy("https://management.example", "regional-secret-value", ""); err == nil {
		t.Fatal("accepted missing private CA bundle")
	}
	if _, err := NewRegionalRecoveryProxy("https://management.example", "", "/unused"); err == nil {
		t.Fatal("accepted missing shared credential")
	}
}

func TestRegionalRecoveryProxyVerifiesPrivateCAAndServiceName(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer backend.Close()
	caFile := writeTestCA(t, backend.Certificate())
	proxy, err := NewRegionalRecoveryProxy(backend.URL, "regional-secret-value", caFile)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(handler http.Handler) int {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/recovery/status", nil))
		return rec.Code
	}
	if got := serve(proxy); got != http.StatusNoContent {
		t.Fatalf("trusted private service status=%d, want 204", got)
	}
	wrongNameURL := strings.Replace(backend.URL, "127.0.0.1", "localhost", 1)
	wrongName, err := NewRegionalRecoveryProxy(wrongNameURL, "regional-secret-value", caFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := serve(wrongName); got != http.StatusServiceUnavailable {
		t.Fatalf("wrong service name status=%d, want 503", got)
	}
	wrongCA, err := NewRegionalRecoveryProxy(backend.URL, "regional-secret-value", writeUnrelatedTestCA(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := serve(wrongCA); got != http.StatusServiceUnavailable {
		t.Fatalf("wrong CA status=%d, want 503", got)
	}

	nonHybrid := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	nonHybrid.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	nonHybrid.StartTLS()
	defer nonHybrid.Close()
	nonHybridProxy, err := NewRegionalRecoveryProxy(nonHybrid.URL, "regional-secret-value", writeTestCA(t, nonHybrid.Certificate()))
	if err != nil {
		t.Fatal(err)
	}
	if got := serve(nonHybridProxy); got != http.StatusServiceUnavailable {
		t.Fatalf("non-hybrid peer status=%d, want 503", got)
	}
}

func TestRegionalRecoveryProxyDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	destination := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer destination.Close()
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer backend.Close()
	proxy, err := NewRegionalRecoveryProxy(backend.URL, "regional-secret-value", writeTestCA(t, backend.Certificate()))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/recovery/status", nil))
	if rec.Code != http.StatusFound || redirected {
		t.Fatalf("redirect status=%d destination reached=%t, want 302 and no follow", rec.Code, redirected)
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
