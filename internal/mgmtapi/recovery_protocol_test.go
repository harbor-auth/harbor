package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type protocolFake struct {
	startHash     string
	startEmail    string
	startMode     string
	proof         RecoveryProofSubmission
	proofHash     string
	finishHash    string
	cancelConfirm int
	cancelErr     error
}

func (f *protocolFake) Start(_ context.Context, _, hash, email, _, mode string) error {
	f.startHash, f.startEmail, f.startMode = hash, email, mode
	return nil
}
func (f *protocolFake) Status(_ context.Context, _, _ string) (RecoveryPublicStatus, error) {
	return RecoveryPublicStatus{State: "pending"}, nil
}
func (f *protocolFake) ConfirmCancellation(_ context.Context, _, _ string) error {
	f.cancelConfirm++
	return f.cancelErr
}
func (f *protocolFake) VerifyProofs(_ context.Context, _, hash string, proof RecoveryProofSubmission) error {
	f.proofHash, f.proof = hash, proof
	return nil
}
func (f *protocolFake) BeginReplacement(_ context.Context, _, _ string) (json.RawMessage, error) {
	return json.RawMessage(`{"publicKey":{"challenge":"challenge"}}`), nil
}
func (f *protocolFake) FinishReplacement(_ context.Context, _, hash string, _ []byte) error {
	f.finishHash = hash
	return nil
}

func recoveryMutationRequest(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Origin", "https://harbor.example")
	r.Host = "harbor.example"
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestPostRecoveryStartSetsHashedBrowserBinding(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	rec := httptest.NewRecorder()
	s.PostRecoveryStart(rec, recoveryMutationRequest(http.MethodPost, "/recovery/start", `{"email":"person@example.com","delivery_mode":"immediate_mixed"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != RecoveryBrowserCookieName || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("recovery cookie = %#v", cookies)
	}
	if flow.startHash == "" || flow.startHash == cookies[0].Value {
		t.Fatal("service must receive a one-way hash, never the browser cookie")
	}
	if flow.startEmail != "person@example.com" {
		t.Fatalf("start email=%q", flow.startEmail)
	}
	if flow.startMode != "immediate_mixed" {
		t.Fatalf("start mode=%q", flow.startMode)
	}
	if strings.Contains(rec.Body.String(), "person@example.com") {
		t.Fatalf("start response disclosed account identifier: %s", rec.Body.String())
	}
}

func TestRecoveryRoutesRequireRegionalProxyCredentialWhenConfigured(t *testing.T) {
	mux := NewRecoveryOperationsHandler(&protocolFake{}, "EU", nil, "shared-regional-secret")
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/recovery/start"}, {http.MethodGet, "/recovery/status"},
		{http.MethodPost, "/recovery/proof"}, {http.MethodPost, "/recovery/replacement/begin"},
		{http.MethodPost, "/recovery/replacement/finish"}, {http.MethodPost, "/recovery/cancel-confirmation"},
	} {
		req := httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`))
		req.Host = "harbor.example"
		req.Header.Set("Origin", "https://harbor.example")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s status=%d, want 403", route.method, route.path, rec.Code)
		}
		req = httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`))
		req.Host = "harbor.example"
		req.Header.Set("Origin", "https://harbor.example")
		req.Header.Set("X-Harbor-Recovery-Proxy", "shared-regional-secret")
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code == http.StatusForbidden {
			t.Errorf("%s %s rejected configured regional proxy", route.method, route.path)
		}
	}
}

func TestManagementRoutesDoNotRegisterRegionalRecoveryOperations(t *testing.T) {
	server := newTestServer(nil).WithRecoveryProtocol(&protocolFake{}).WithRecoveryProxyToken("shared-regional-secret")
	mux := http.NewServeMux()
	server.Routes(mux)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/recovery/start"},
		{http.MethodGet, "/recovery/cancel-confirmation?token=opaque"},
		{http.MethodPost, "/recovery/cancel-confirmation"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s status=%d, want 404 when regional handler is not mounted", route.method, route.path, rec.Code)
		}
	}
}

func TestRecoveryCancellationRoutesRequireRegionalProxyCredential(t *testing.T) {
	flow := &protocolFake{}
	handler := NewRecoveryOperationsHandler(flow, "EU", nil, "shared-regional-secret")
	for _, route := range []struct {
		method string
		target string
		body   string
		want   int
	}{
		{http.MethodGet, "/recovery/cancel-confirmation?token=opaque", "", http.StatusOK},
		{http.MethodPost, "/recovery/cancel-confirmation", `{"confirmation_token":"opaque"}`, http.StatusAccepted},
	} {
		for _, credential := range []struct {
			name  string
			value string
			want  int
		}{
			{"missing", "", http.StatusForbidden},
			{"spoofed", "client-controlled-value", http.StatusForbidden},
			{"valid", "shared-regional-secret", route.want},
		} {
			req := httptest.NewRequest(route.method, route.target, strings.NewReader(route.body))
			req.Host = "harbor.example"
			if route.method == http.MethodPost {
				req.Header.Set("Origin", "https://harbor.example")
				req.Header.Set("Content-Type", "application/json")
			}
			if credential.value != "" {
				req.Header.Set("X-Harbor-Recovery-Proxy", credential.value)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != credential.want {
				t.Errorf("%s %s with %s credential status=%d, want %d: %s", route.method, route.target, credential.name, rec.Code, credential.want, rec.Body.String())
			}
		}
	}
	if flow.cancelConfirm != 1 {
		t.Fatalf("valid POST confirmation reached protocol %d times, want 1", flow.cancelConfirm)
	}
}

func TestRecoveryProofRequiresSameBrowserAndSubmitsAllProofsTogether(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := recoveryMutationRequest(http.MethodPost, "/recovery/proof", `{"proofs":[{"method":"totp","code":"app"},{"method":"recovery_code","code":"saved"}]}`)
	r.AddCookie(&http.Cookie{Name: RecoveryBrowserCookieName, Value: "browser-secret"})
	rec := httptest.NewRecorder()
	s.PostRecoveryProof(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(flow.proof.Proofs) != 2 || flow.proof.Proofs[0].Method != "totp" || flow.proof.Proofs[1].Method != "recovery_code" {
		t.Fatalf("proofs were not submitted together: %+v", flow.proof)
	}
	if flow.proofHash != recoveryBrowserHash("browser-secret") {
		t.Fatal("proof was not bound to the starting browser cookie")
	}
}

func TestRecoveryProofRejectsSameCodeTwiceBeforeService(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := recoveryMutationRequest(http.MethodPost, "/recovery/proof", `{"proofs":[{"method":"email","code":"ABCD-1234"},{"method":"email","code":"abcd1234"}]}`)
	r.AddCookie(&http.Cookie{Name: RecoveryBrowserCookieName, Value: "browser-secret"})
	rec := httptest.NewRecorder()
	s.PostRecoveryProof(rec, r)
	if rec.Code != http.StatusBadRequest || flow.proofHash != "" {
		t.Fatalf("status=%d service hash=%q body=%s", rec.Code, flow.proofHash, rec.Body.String())
	}
}

func TestRecoveryCancelConfirmationIsUniform(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := recoveryMutationRequest(http.MethodPost, "/recovery/cancel-confirmation", `{"confirmation_token":"opaque"}`)
	rec := httptest.NewRecorder()
	s.PostRecoveryCancelConfirmation(rec, r)
	if rec.Code != http.StatusAccepted || flow.cancelConfirm != 1 {
		t.Fatalf("cancel status=%d body=%s confirms=%d", rec.Code, rec.Body.String(), flow.cancelConfirm)
	}
	if !strings.Contains(rec.Body.String(), `"status":"processed"`) {
		t.Fatalf("unexpected cancellation response: %s", rec.Body.String())
	}
}

func TestRecoveryCancellationFailsClosedWhenStoreUnavailable(t *testing.T) {
	flow := &protocolFake{cancelErr: http.ErrNoCookie}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := recoveryMutationRequest(http.MethodPost, "/recovery/cancel-confirmation", `{"confirmation_token":"opaque"}`)
	rec := httptest.NewRecorder()
	s.PostRecoveryCancelConfirmation(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s, want 503", rec.Code, rec.Body.String())
	}
}

func TestRecoveryReplacementReusesAndClearsBrowserCookie(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := recoveryMutationRequest(http.MethodPost, "/recovery/replacement/finish", `{}`)
	r.AddCookie(&http.Cookie{Name: RecoveryBrowserCookieName, Value: "same-browser"})
	rec := httptest.NewRecorder()
	s.PostRecoveryReplacementFinish(rec, r)
	if rec.Code != http.StatusOK || flow.finishHash != recoveryBrowserHash("same-browser") {
		t.Fatalf("finish status=%d body=%s", rec.Code, rec.Body.String())
	}
	cleared := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == RecoveryBrowserCookieName && cookie.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("successful replacement must clear the recovery cookie")
	}
}

func TestRecoveryMutationsRequireOrigin(t *testing.T) {
	flow := &protocolFake{}
	s := newTestServer(nil).WithRecoveryProtocol(flow)
	r := httptest.NewRequest(http.MethodPost, "/recovery/start", strings.NewReader(`{"email":"a@example.com"}`))
	rec := httptest.NewRecorder()
	s.PostRecoveryStart(rec, r)
	if rec.Code != http.StatusForbidden || flow.startHash != "" {
		t.Fatalf("status=%d start hash=%q", rec.Code, flow.startHash)
	}
}
