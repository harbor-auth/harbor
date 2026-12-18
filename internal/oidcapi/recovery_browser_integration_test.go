//go:build integration

package oidcapi_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/harbor-auth/harbor/internal/gen/openapi"
	"github.com/harbor-auth/harbor/internal/mgmtapi"
	"github.com/harbor-auth/harbor/internal/oidcapi"
)

func TestRecoveryCancellationBrowserThroughHotProxy(t *testing.T) {
	const proxyToken = "local-recovery-proxy-token-for-browser-integration"
	validToken := `valid-cancel-token"><script>window.recoveryTokenInjected=true</script>`
	protocol := &browserCancellationProtocol{validToken: validToken, failures: map[string]bool{"unknown-cancellation-token": true}}
	management := httptest.NewUnstartedServer(mgmtapi.NewRecoveryOperationsHandler(protocol, "EU", nil, proxyToken))
	management.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	management.StartTLS()
	defer management.Close()

	caPath := filepath.Join(t.TempDir(), "management-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: management.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	proxy, err := oidcapi.NewRegionalRecoveryProxy(management.URL, proxyToken, caPath)
	if err != nil {
		t.Fatal(err)
	}
	hotHandler := openapi.HandlerFromMux(oidcapi.New(oidcapi.Config{RecoveryHandler: proxy}), http.NewServeMux())
	hot := httptest.NewServer(hotHandler)
	defer hot.Close()

	chrome := recoveryBrowserChromeExecutable(t)
	screenshotDir, err := filepath.Abs(filepath.Join("..", "mgmtapi", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]string{
		"hotURL":           hot.URL,
		"validToken":       validToken,
		"invalidToken":     "unknown-cancellation-token",
		"chromeExecutable": chrome,
		"screenshotDir":    screenshotDir,
	}
	fixtureData, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(t.TempDir(), "recovery-cancellation-fixture.json")
	if err := os.WriteFile(fixturePath, fixtureData, 0600); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join("..", "mgmtapi", "testdata", "recovery_cancel_browser.cjs")
	command := exec.Command("node", scriptPath, fixturePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Chromium cancellation flow through Hot and Management failed: %v\n%s", err, output)
	} else {
		t.Logf("Chromium cancellation flow through Hot and Management: %s", output)
	}

	protocol.mu.Lock()
	defer protocol.mu.Unlock()
	if !reflect.DeepEqual(protocol.cancelTokens, []string{validToken, "unknown-cancellation-token"}) {
		t.Fatalf("Management cancellation calls = %#v; GET must not mutate and only the two form POSTs should arrive", protocol.cancelTokens)
	}
}

func recoveryBrowserChromeExecutable(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{os.Getenv("CHROME_BIN"), "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if candidate == "" {
			continue
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Fatal("Chrome or Chromium is required for the recovery cancellation browser integration test (set CHROME_BIN)")
	return ""
}

type browserCancellationProtocol struct {
	mu           sync.Mutex
	validToken   string
	failures     map[string]bool
	cancelTokens []string
}

func (p *browserCancellationProtocol) Start(context.Context, string, string, string, string, string) error {
	return nil
}

func (p *browserCancellationProtocol) Status(context.Context, string, string) (mgmtapi.RecoveryPublicStatus, error) {
	return mgmtapi.RecoveryPublicStatus{State: "pending"}, nil
}

func (p *browserCancellationProtocol) ConfirmCancellation(_ context.Context, _, token string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancelTokens = append(p.cancelTokens, token)
	if token != p.validToken || p.failures[token] {
		return errors.New("test cancellation rejected")
	}
	return nil
}

func (p *browserCancellationProtocol) VerifyProofs(context.Context, string, string, mgmtapi.RecoveryProofSubmission) error {
	return nil
}

func (p *browserCancellationProtocol) BeginReplacement(context.Context, string, string) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}

func (p *browserCancellationProtocol) FinishReplacement(context.Context, string, string, []byte) error {
	return nil
}
