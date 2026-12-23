//go:build integration

package mgmtapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/harbor-auth/harbor/internal/bff"
	"github.com/harbor-auth/harbor/internal/clients"
	"github.com/harbor-auth/harbor/internal/crypto"
	"github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/mfa"
	"github.com/harbor-auth/harbor/internal/mgmtapi"
	"github.com/harbor-auth/harbor/internal/signup"
	"github.com/harbor-auth/harbor/internal/webauthn"
	"github.com/harbor-auth/harbor/internal/workers"
	"github.com/harbor-auth/harbor/web"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// TestOwnerRecoveryBrowserIntegration runs the real settings page, BFF session
// middleware, management handlers, SQL, Redis, mail worker and Chromium WebAuthn
// virtual authenticator against isolated local services.
func TestOwnerRecoveryBrowserIntegration(t *testing.T) {
	databaseURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if databaseURL == "" {
		databaseURL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if databaseURL == "" {
		t.Fatal("DATABASE_URL is required for the owner recovery browser integration test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "owner_browser_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, dropErr := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); dropErr != nil {
			t.Errorf("drop isolated integration schema: %v", dropErr)
		}
	}()
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	migrations, err := filepath.Glob("../../db/migrations/*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range migrations {
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, string(b)); e != nil {
			t.Fatalf("%s: %v", p, e)
		}
	}
	redisOpts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		t.Fatal(err)
	}
	rc := redis.NewClient(redisOpts)
	defer func() {
		if closeErr := rc.Close(); closeErr != nil {
			t.Errorf("close isolated Redis client: %v", closeErr)
		}
	}()
	if err = rc.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	key := bytes.Repeat([]byte{3}, 32)
	keys := crypto.NewUserKeyProvider(crypto.NewKMSKeyProvider(crypto.NewFakeKMSClient(), crypto.NewStaticKEKResolver(map[string]string{"EU": "owner-browser-eu"})), nil)
	identifiers := clients.NewDBIdentifierStore(pool, keys, crypto.NewCipher()).WithRecoveryLookupKey(key)
	enroller := identity.NewEnroller(keys, crypto.NewCipher(), clients.NewDBUserPersister(q))
	mailer := &browserSignupMail{}
	flow, err := signup.New(signup.NewRedisChallenges(rc), mailer, keys, key, enroller, identifiers)
	if err != nil {
		t.Fatal(err)
	}
	enrollSessions := mgmtapi.NewRedisEnrollmentSessionStore(rc)
	srv, err := mgmtapi.New(enroller, enrollSessions, browserRegistrationStore{}, "https://127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithEmailSignup(flow).WithSignupRegion("EU")
	ownerEmail := "owner-" + uuid.NewString() + "@example.com"
	startBody, err := json.Marshal(map[string]string{"email": ownerEmail, "region": "EU"})
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRecorder()
	seedMux := http.NewServeMux()
	srv.Routes(seedMux)
	seedMux.ServeHTTP(start, httptest.NewRequest("POST", "/enroll", bytes.NewReader(startBody)))
	if start.Code != http.StatusAccepted {
		t.Fatalf("signup start: %d %s", start.Code, start.Body)
	}
	var seedCookie *http.Cookie
	for _, c := range start.Result().Cookies() {
		if c.Name == mgmtapi.SignupVerificationCookieName {
			seedCookie = c
		}
	}
	verify := httptest.NewRequest("POST", "/enroll/verify", strings.NewReader(fmt.Sprintf(`{"code":%q}`, mailer.code)))
	verify.AddCookie(seedCookie)
	verified := httptest.NewRecorder()
	seedMux.ServeHTTP(verified, verify)
	if verified.Code != http.StatusCreated {
		t.Fatalf("signup verify: %d %s", verified.Code, verified.Body)
	}
	var enrolled struct {
		UserID string `json:"user_id"`
	}
	if err = json.Unmarshal(verified.Body.Bytes(), &enrolled); err != nil {
		t.Fatal(err)
	}
	uid := pgtype.UUID{Bytes: uuid.MustParse(enrolled.UserID), Valid: true}
	if _, err = pool.Exec(ctx, "UPDATE users SET status='active' WHERE id=$1", uid); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := make([]byte, 32), make([]byte, 32)
	priv.X.FillBytes(x)
	priv.Y.FillBytes(y)
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 16)
	if _, err = rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	credStore := webauthn.NewDBStore(q).WithPool(pool)
	if err = credStore.AddCredential(ctx, uid.Bytes[:], gowebauthn.Credential{ID: credID, PublicKey: cose, Authenticator: gowebauthn.Authenticator{AAGUID: make([]byte, 16)}}); err != nil {
		t.Fatal(err)
	}
	protocol, err := mgmtapi.NewRegionalRecoveryProtocol(pool, "EU", key)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithPrimaryContactEnsurer(identifiers)
	fixtureListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fixtureOrigin := fmt.Sprintf("https://localhost:%d", fixtureListener.Addr().(*net.TCPAddr).Port)
	redisSession := bff.NewRedisBFFSessionStore(rc, 5*time.Minute)
	sessionID := "owner-browser-" + uuid.NewString()
	if err = redisSession.Create(ctx, bff.BFFSessionRecord{RequestID: sessionID, UserID: enrolled.UserID, SessionScope: bff.SessionScopeFull, ReturnTo: "https://cloud.example/portal/start", ExpiresAt: time.Now().Add(5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	versionStore := clients.NewDBAccountSessionVersions(q)
	clientID := "owner-browser-client"
	if _, err = pool.Exec(ctx, `INSERT INTO relying_parties(client_id,name,sector_id,token_format) VALUES($1,'Browser Fixture','owner-browser','jwt')`, clientID); err != nil {
		t.Fatal(err)
	}
	ver, err := versionStore.CurrentSessionVersion(ctx, enrolled.UserID, "EU")
	if err != nil {
		t.Fatal(err)
	}
	if err = versionStore.BindAccessToken(ctx, "fixture-before", enrolled.UserID, "EU", clientID, ver, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, e := versionStore.RecordVersionedBusinessDecision(ctx, "fixture-before", clientID, "EU", "record", true, time.Now().UnixNano()); e != nil || !ok {
		t.Fatalf("seed owner eligibility: %v %v", ok, e)
	}
	passkeySessions := webauthn.NewRedisSessionStore(rc, 5*time.Minute)
	passkeyService, err := webauthn.NewService(webauthn.Config{RPID: "localhost", RPDisplayName: "Harbor", RPOrigins: []string{fixtureOrigin}}, credStore, passkeySessions)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithOwnerSettingsPasskeys(passkeyService)
	activeFactorID := uuid.New()
	api, err := mgmtapi.New(enroller, enrollSessions, browserRegistrationStore{}, "https://127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	api.WithOwnerRecovery(protocol).WithCallerSource(browserCaller{}).WithRecovery(identity.NewRecoveryManager(), nil, nil, nil)
	templates, err := web.ParseDashboardTemplates()
	if err != nil {
		t.Fatal(err)
	}
	dash, err := bff.NewDashboardHandler(clients.NewDBGrantStore(q), clients.NewDBSessionStoreWithPool(q, pool), clients.NewDBDashboardCredentialStore(q), nil, nil, templates, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	api.Routes(mux)
	dash.WithSignupReturnTo(redisSession, []string{"cloud.example"}).Routes(mux)
	mailCapture := &browserRecoveryMailCapture{}
	consentRequestID := uuid.New()
	consentCookieHash := bytes.Repeat([]byte{7}, 32)
	consentTokenID := "authenticator-consent-before-" + uuid.NewString()
	dispatch, err := workers.NewEncryptedRecoveryMailDispatcher(key, mailCapture)
	if err != nil {
		t.Fatal(err)
	}
	mailStore, err := workers.NewDBRecoveryMailStore(q, dispatch)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := workers.NewRecoveryMailWorker(mailStore, "EU", 10)
	if err != nil {
		t.Fatal(err)
	}
	mailMux := http.NewServeMux()
	mailMux.HandleFunc("GET /__fixture/mail/latest", func(w http.ResponseWriter, r *http.Request) {
		mailCapture.mu.Lock()
		defer mailCapture.mu.Unlock()
		if _, err := fmt.Fprintf(w, `{"body":%q}`, mailCapture.body); err != nil {
			t.Errorf("write captured mail fixture response: %v", err)
		}
	})
	mailMux.HandleFunc("POST /__fixture/prepare-auth-consent", func(w http.ResponseWriter, r *http.Request) {
		currentVersion, e := versionStore.CurrentSessionVersion(r.Context(), enrolled.UserID, "EU")
		if e == nil {
			e = versionStore.BindAccessToken(r.Context(), consentTokenID, enrolled.UserID, "EU", clientID, currentVersion, time.Now().Add(time.Hour))
		}
		if e == nil {
			_, e = q.CreateRecoveryRequest(r.Context(), db.CreateRecoveryRequestParams{
				ID: pgtype.UUID{Bytes: consentRequestID, Valid: true}, BrowserCookieHash: consentCookieHash,
				ExpiresAt:    pgtype.Timestamptz{Time: time.Now().Add(20 * time.Minute), Valid: true},
				DeliveryMode: "delayed_email", UserID: uid, Region: "EU",
			})
		}
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	mailMux.HandleFunc("GET /__fixture/check-auth-consent", func(w http.ResponseWriter, r *http.Request) {
		state, e := q.GetAccountSecurityState(r.Context(), db.GetAccountSecurityStateParams{UserID: uid, Region: "EU"})
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		var requestState string
		if e = pool.QueryRow(r.Context(), `SELECT state FROM recovery_requests WHERE id=$1 AND user_id=$2 AND region='EU'`, consentRequestID, uid).Scan(&requestState); e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		_, tokenErr := q.GetCurrentAccountTokenBinding(r.Context(), db.GetCurrentAccountTokenBindingParams{TokenID: consentTokenID, ClientID: clientID, Region: "EU"})
		if state.RecoveryAuthenticatorEnabled && requestState == "canceled" && tokenErr != nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "consent did not atomically invalidate request and old token", http.StatusConflict)
	})
	combined := http.NewServeMux()
	combined.Handle("/", bff.Middleware(redisSession)(mux))
	combined.Handle("/__fixture/", mailMux)
	workerCtx, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-ticker.C:
				if runErr := worker.RunOnce(workerCtx); runErr != nil && workerCtx.Err() == nil {
					t.Errorf("deliver captured owner recovery mail: %v", runErr)
				}
			}
		}
	}()
	https := httptest.NewUnstartedServer(combined)
	https.Listener = fixtureListener
	https.StartTLS()
	defer https.Close()
	if _, err = pool.Exec(ctx, "INSERT INTO mfa_factors (id,user_id,region,type,secret,used) VALUES ($1,$2,'EU','totp',decode('01','hex'),true)", activeFactorID, uid); err != nil {
		t.Fatal(err)
	}
	pendingFactorID := uuid.New()
	if _, err = pool.Exec(ctx, "INSERT INTO mfa_factors (id,user_id,region,type,secret,used) VALUES ($1,$2,'EU','totp',decode('02','hex'),false)", pendingFactorID, uid); err != nil {
		t.Fatal(err)
	} // readiness and consent must count only a confirmed factor
	mfaStore := mfa.NewDBStore(q)
	for _, factorID := range []uuid.UUID{pendingFactorID, activeFactorID} {
		if used, err := mfaStore.ConsumeTOTPTimeStep(ctx, enrolled.UserID, factorID.String(), 12345); err != nil || !used {
			t.Fatalf("ordinary MFA should consume its first code before recovery opt-in: used=%v err=%v", used, err)
		}
		if used, err := mfaStore.ConsumeTOTPTimeStep(ctx, enrolled.UserID, factorID.String(), 12345); err != nil || used {
			t.Fatalf("ordinary MFA should reject a replay: used=%v err=%v", used, err)
		}
	}
	if rows, err := q.ConsumeRecoveryTOTPTimeStep(ctx, db.ConsumeRecoveryTOTPTimeStepParams{
		UserID: uid, Region: "EU", FactorID: pgtype.UUID{Bytes: activeFactorID, Valid: true}, TimeStep: 12346,
	}); err != nil || rows != 0 {
		t.Fatalf("account recovery must still require explicit opt-in: rows=%d err=%v", rows, err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]string{"baseURL": strings.Replace(https.URL, "127.0.0.1", "localhost", 1), "sessionCookie": sessionID, "rpId": "localhost", "credentialId": base64.StdEncoding.EncodeToString(credID), "privateKey": base64.StdEncoding.EncodeToString(privateDER), "userId": enrolled.UserID, "region": "EU", "clientId": clientID, "ownerEmail": ownerEmail, "activeFactorId": activeFactorID.String(), "pendingFactorId": pendingFactorID.String(), "chromeExecutable": recoveryChromeExecutable(t)}
	jsonData, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(t.TempDir(), "fixture.json")
	if err = os.WriteFile(fixturePath, jsonData, 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("testdata", "owner_recovery_browser.cjs")
	cmd := exec.Command("node", script, fixturePath)
	cmd.Env = append(os.Environ(), "PLAYWRIGHT_SKIP_BROWSER_GC=1")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("Chromium owner journey failed: %v\n%s", e, out)
	} else {
		t.Logf("Chromium owner journey: %s", out)
	}
	state, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: "EU"})
	if err != nil || state.RecoveryPolicy != "business_two_email" || !state.BusinessProtected {
		t.Fatalf("persisted owner policy: %+v %v", state, err)
	}
	if !state.RecoveryAuthenticatorEnabled {
		t.Fatal("authenticator recovery was not enabled by the fresh passkey ceremony")
	}
	var usableCodes int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id=$1 AND used_at IS NULL`, uid).Scan(&usableCodes); err != nil {
		t.Fatal(err)
	}
	if usableCodes != 9 {
		t.Fatalf("confirmed code rotation left %d usable codes, want 9 after consuming one confirmation code", usableCodes)
	}
	newVersion, err := versionStore.CurrentSessionVersion(ctx, enrolled.UserID, "EU")
	if err != nil {
		t.Fatal(err)
	}
	if err = versionStore.BindAccessToken(ctx, "fixture-after", enrolled.UserID, "EU", clientID, newVersion, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, e := versionStore.RecordVersionedBusinessDecision(ctx, "fixture-after", clientID, "EU", "record", true, time.Now().UnixNano()); e != nil || !ok {
		t.Fatalf("new login eligibility: %v %v", ok, e)
	}
	if ready, e := versionStore.BusinessRecoveryReady(ctx, "fixture-after", clientID, "EU"); e != nil || !ready {
		t.Fatalf("new login readiness: %v %v", ready, e)
	}
	// Exercise the explicit non-owner Cloud binding predicate independently of
	// the owner two-email journey above. Confirmed codes can establish protected
	// readiness without changing the owner-only policy.
	if _, err = pool.Exec(ctx, `UPDATE account_security_state SET recovery_policy='email', business_protected=false WHERE user_id=$1 AND region='EU'`, uid); err != nil {
		t.Fatal(err)
	}
	current, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: "EU"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM business_recovery_decision_heads WHERE user_id=$1 AND region='EU' AND client_id=$2`, uid, clientID); err != nil {
		t.Fatal(err)
	}
	nonOwnerToken := "fixture-non-owner"
	if _, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,$4,now()+interval '1 hour')`, nonOwnerToken, uid, clientID, current.SessionVersion); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO business_recovery_eligibility(user_id,region,client_id,token_id,owner_eligible,expires_at) VALUES($1,'EU',$2,$3,false,now()+interval '1 hour')`, uid, clientID, nonOwnerToken); err != nil {
		t.Fatal(err)
	}
	intentID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_settings_intents(id,user_id,region,session_id,webauthn_session_hash,change_hash,owner_eligible,expires_at,consumed_at) VALUES($1,$2,'EU','fixture-session',$3,$4,false,now()+interval '5 minutes',now())`, intentID, uid, bytes.Repeat([]byte{7}, 32), []byte("confirmed-codes")); err != nil {
		t.Fatal(err)
	}
	rows, err := q.EnableBusinessProtectionFromRecoveryCodes(ctx, db.EnableBusinessProtectionFromRecoveryCodesParams{UserID: uid, Region: "EU", IntentID: pgtype.UUID{Bytes: intentID, Valid: true}, SessionID: "fixture-session"})
	if err != nil || rows != 1 {
		t.Fatalf("confirmed code non-owner activation: rows=%d err=%v", rows, err)
	}
	protected, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: "EU"})
	if err != nil || !protected.BusinessProtected || protected.RecoveryPolicy != "protected" {
		t.Fatalf("non-owner readiness policy: %+v %v", protected, err)
	}
}

func recoveryChromeExecutable(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{os.Getenv("CHROME_BIN"), "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if candidate == "" {
			continue
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Fatal("Chrome or Chromium is required for the owner recovery browser integration test (set CHROME_BIN)")
	return ""
}

type browserSignupMail struct{ code string }

func (m *browserSignupMail) SendCode(_ context.Context, _, code string) error {
	m.code = code
	return nil
}

type browserRegistrationStore struct{}

func (browserRegistrationStore) Create(context.Context, clients.NewRegisteredClient) (clients.RegisteredClient, error) {
	return clients.RegisteredClient{}, fmt.Errorf("unused")
}

type browserCaller struct{}

func (browserCaller) CallerID(ctx context.Context) string  { return bff.UserIDFromContext(ctx) }
func (browserCaller) SessionID(ctx context.Context) string { return bff.SessionIDFromContext(ctx) }

type browserRecoveryMailCapture struct {
	mu   sync.Mutex
	body string
}

func (m *browserRecoveryMailCapture) SendMessage(_ context.Context, _ string, _ string, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.body = body
	return nil
}
