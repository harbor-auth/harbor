//go:build integration

package mgmtapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	webauthnsvc "github.com/harbor-auth/harbor/internal/webauthn"
	"github.com/harbor-auth/harbor/internal/workers"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func forgeRuntimeRecoveryAttestation(rpID, origin, challenge string) ([]byte, error) {
	attestation, _, _, _, err := forgeRuntimeRecoveryCredential(rpID, origin, challenge)
	return attestation, err
}

func forgeRuntimeRecoveryCredential(rpID, origin, challenge string) ([]byte, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	x, y := make([]byte, 32), make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	coseKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	credID := make([]byte, 16)
	if _, err := rand.Read(credID); err != nil {
		return nil, nil, nil, nil, err
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte(nil), rpHash[:]...)
	authData = append(authData, 0x45)
	authData = append(authData, make([]byte, 4)...)
	authData = append(authData, make([]byte, 16)...)
	n := make([]byte, 2)
	binary.BigEndian.PutUint16(n, uint16(len(credID)))
	authData = append(authData, n...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)
	attObj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(credID)
	attestation, err := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "response": map[string]string{"attestationObject": base64.RawURLEncoding.EncodeToString(attObj), "clientDataJSON": base64.RawURLEncoding.EncodeToString(clientData)}})
	return attestation, key, credID, coseKey, err
}

func forgeRuntimeRecoveryAssertion(rpID, origin, challenge string, credentialID, userHandle []byte, key *ecdsa.PrivateKey, signCount uint32) ([]byte, error) {
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte(nil), rpHash[:]...)
	authData = append(authData, 0x05) // user present and user verified
	count := make([]byte, 4)
	binary.BigEndian.PutUint32(count, signCount)
	authData = append(authData, count...)
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	if err != nil {
		return nil, err
	}
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), clientHash[:]...)
	signedHash := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, key, signedHash[:])
	if err != nil {
		return nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(credentialID)
	response := map[string]string{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"signature":         base64.RawURLEncoding.EncodeToString(signature),
		"userHandle":        base64.RawURLEncoding.EncodeToString(userHandle),
	}
	return json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "response": response})
}

type runtimeRecoveryMailCapture struct {
	to, subject, body string
	count             int
	bodies            []string
	recipients        []string
}

func (c *runtimeRecoveryMailCapture) SendMessage(_ context.Context, to, subject, body string) error {
	c.to, c.subject, c.body = to, subject, body
	c.count++
	c.bodies = append(c.bodies, body)
	c.recipients = append(c.recipients, to)
	return nil
}

func TestRecoveryEnabledRuntimeStartStatusIntegration(t *testing.T) {
	ctx := context.Background()
	dsn := requiredIntegrationDatabaseURL(t)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "recovery_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg, err := pgxpool.ParseConfig(dsn)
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
	for _, migration := range migrations {
		sql, err := os.ReadFile(migration)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", migration, err)
		}
	}

	lookupKey := []byte("0123456789abcdef0123456789abcdef")
	email := "recovery@example.test"
	lookup := hmac.New(sha256.New, lookupKey)
	_, _ = lookup.Write([]byte("harbor-signup-v1:identifier:EU:email\x00" + email))
	userID, contactID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret)
		VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO account_identifiers(user_id,region,kind,lookup_hash,encrypted_value)
		VALUES($1,'EU','email',$2,decode('03','hex'))`, userID, lookup.Sum(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy)
		VALUES($1,'EU','email')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role)
		VALUES($1,$2,'EU',$3,decode('04','hex'),now(),'primary')`, contactID, userID, lookup.Sum(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,user_id,region,type,webauthn_pubkey,webauthn_cred_id) VALUES($1,$2,'EU','passkey',decode('01','hex'),decode('02','hex'))`, uuid.New(), userID); err != nil {
		t.Fatal(err)
	}

	protocol, err := NewRegionalRecoveryProtocol(pool, "EU", lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithRecoveryCancellationURL("https://harbor.example/recovery/cancel-confirmation")
	credentialStore := webauthnsvc.NewDBStore(db.New(pool)).WithPool(pool)
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		redisURL = "redis://127.0.0.1:6379/15"
	}
	redisOptions, err := redis.ParseURL(redisURL)
	if err != nil {
		t.Fatalf("parse integration REDIS_URL: %v", err)
	}
	redisOptions.DB = 15 // isolate this regression from other local Redis fixtures.
	redisClient := redis.NewClient(redisOptions)
	defer func() { _ = redisClient.Close() }() //nolint:errcheck // cleanup only; ping assertions cover connectivity.
	if err := redisClient.Ping(ctx).Err(); err != nil {
		t.Fatalf("integration Redis is required: %v", err)
	}
	registration := webauthnsvc.NewRedisSessionStore(redisClient, 5*time.Minute)
	registrationService, err := webauthnsvc.NewService(webauthnsvc.Config{RPID: "example.test", RPDisplayName: "Harbor", RPOrigins: []string{"https://example.test"}}, credentialStore, registration)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithRecoveryRegistration(registrationService, credentialStore)
	const proxyToken = "local-recovery-proxy-token-for-integration"
	management := newTestServer(nil).WithRecoveryProtocol(protocol).WithRecoveryProxyToken(proxyToken)
	managementMux := http.NewServeMux()
	management.Routes(managementMux)
	managementMux.HandleFunc("GET /recovery/cancel-confirmation", management.GetRecoveryCancelConfirmation)
	managementServer := httptest.NewServer(managementMux)
	defer managementServer.Close()
	target, err := url.Parse(managementServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	operations := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
		r.Out.Header.Set("X-Harbor-Recovery-Proxy", proxyToken)
	}}
	start := recoveryMutationRequest(http.MethodPost, "/recovery/start", `{"email":"`+email+`"}`)
	start.Host = "EU"
	start.Header.Set("Origin", "https://EU")
	startRec := httptest.NewRecorder()
	operations.ServeHTTP(startRec, start)
	if startRec.Code != http.StatusAccepted {
		t.Fatalf("start returned %d: %s", startRec.Code, startRec.Body.String())
	}
	var accepted map[string]string
	if err := json.Unmarshal(startRec.Body.Bytes(), &accepted); err != nil || accepted["status"] != "accepted" {
		t.Fatalf("unexpected start response: %s (%v)", startRec.Body.String(), err)
	}
	var browserCookie *http.Cookie
	for _, cookie := range startRec.Result().Cookies() {
		if cookie.Name == RecoveryBrowserCookieName {
			browserCookie = cookie
		}
	}
	if browserCookie == nil {
		t.Fatal("start did not set the browser binding cookie")
	}
	mailer := &runtimeRecoveryMailCapture{}
	dispatcher, err := workers.NewEncryptedRecoveryMailDispatcher(lookupKey, mailer)
	if err != nil {
		t.Fatal(err)
	}
	mailStore, err := workers.NewDBRecoveryMailStore(db.New(pool), dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	mailWorker, err := workers.NewRecoveryMailWorker(mailStore, "EU", 10)
	if err != nil {
		t.Fatal(err)
	}
	scheduler, err := workers.NewDBRecoveryMailCodeScheduler(pool, lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	mailWorker.WithScheduler(scheduler)
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if mailer.count != 1 || mailer.to != email || !strings.Contains(mailer.subject, "recovery") || !strings.Contains(mailer.body, "cancel-confirmation") {
		t.Fatalf("worker did not deliver alert through captured mail boundary: %+v", mailer)
	}
	var acceptedAt pgtype.Timestamptz
	if err := pool.QueryRow(ctx, `SELECT alert_accepted_at FROM recovery_request_contacts
		WHERE region='EU' AND contact_id=$1`, contactID).Scan(&acceptedAt); err != nil || !acceptedAt.Valid {
		t.Fatalf("worker acceptance was not persisted: valid=%v err=%v", acceptedAt.Valid, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE recovery_request_contacts SET alert_accepted_at=now()-interval '16 minutes'
		WHERE region='EU' AND contact_id=$1`, contactID); err != nil {
		t.Fatal(err)
	}
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if mailer.count != 2 || !strings.Contains(mailer.bodies[1], "Your Harbor recovery code is:") {
		t.Fatalf("delayed recovery code was not delivered after the hold: %+v", mailer)
	}

	status := httptest.NewRequest(http.MethodGet, "/recovery/status", nil)
	status.Host = "EU"
	status.AddCookie(browserCookie)
	statusRec := httptest.NewRecorder()
	operations.ServeHTTP(statusRec, status)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status returned %d: %s", statusRec.Code, statusRec.Body.String())
	}
	var public RecoveryPublicStatus
	if err := json.Unmarshal(statusRec.Body.Bytes(), &public); err != nil {
		t.Fatal(err)
	}
	if public.State != "pending" {
		t.Fatalf("status state=%q, want pending", public.State)
	}
	var requestID pgtype.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM recovery_requests WHERE user_id=$1 AND region='EU' AND state='pending'`,
		pgtype.UUID{Bytes: userID, Valid: true}).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	proofCode := strings.TrimSpace(strings.TrimPrefix(mailer.bodies[1], "Your Harbor recovery code is:"))
	proofCode = strings.Fields(proofCode)[0]
	proofBody, err := json.Marshal(RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: proofCode}}})
	if err != nil {
		t.Fatal(err)
	}
	wrongBody, err := json.Marshal(RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: "000000"}}})
	if err != nil {
		t.Fatal(err)
	}
	wrongRequest := recoveryMutationRequest(http.MethodPost, "/recovery/proof", string(wrongBody))
	wrongRequest.Host = "EU"
	wrongRequest.Header.Set("Origin", "https://EU")
	wrongRequest.AddCookie(browserCookie)
	wrongRec := httptest.NewRecorder()
	operations.ServeHTTP(wrongRec, wrongRequest)
	if wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid proof returned %d: %s", wrongRec.Code, wrongRec.Body.String())
	}
	var consumedAt pgtype.Timestamptz
	if err := pool.QueryRow(ctx, `SELECT code_consumed_at FROM recovery_request_contacts
		WHERE request_id=$1 AND contact_id=$2`, requestID, contactID).Scan(&consumedAt); err != nil || consumedAt.Valid {
		t.Fatalf("invalid proof consumed the email code: valid=%v err=%v", consumedAt.Valid, err)
	}
	proofRequest := recoveryMutationRequest(http.MethodPost, "/recovery/proof", string(proofBody))
	proofRequest.Host = "EU"
	proofRequest.Header.Set("Origin", "https://EU")
	proofRequest.AddCookie(browserCookie)
	proofRec := httptest.NewRecorder()
	operations.ServeHTTP(proofRec, proofRequest)
	if proofRec.Code != http.StatusOK {
		t.Fatalf("proof returned %d: %s", proofRec.Code, proofRec.Body.String())
	}
	status = httptest.NewRequest(http.MethodGet, "/recovery/status", nil)
	status.Host = "EU"
	status.AddCookie(browserCookie)
	statusRec = httptest.NewRecorder()
	operations.ServeHTTP(statusRec, status)
	if err := json.Unmarshal(statusRec.Body.Bytes(), &public); err != nil || public.State != "verified" {
		t.Fatalf("verified status=%s, err=%v", statusRec.Body.String(), err)
	}

	var requestCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM recovery_requests WHERE user_id=$1 AND region='EU' AND state='verified'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&requestCount); err != nil || requestCount != 1 {
		t.Fatalf("persisted requests=%d, err=%v", requestCount, err)
	}
	beginRequest := recoveryMutationRequest(http.MethodPost, "/recovery/replacement/begin", `{}`)
	beginRequest.Host = "EU"
	beginRequest.Header.Set("Origin", "https://EU")
	beginRequest.AddCookie(browserCookie)
	beginRec := httptest.NewRecorder()
	operations.ServeHTTP(beginRec, beginRequest)
	if beginRec.Code != http.StatusOK || !json.Valid(beginRec.Body.Bytes()) {
		t.Fatalf("begin replacement returned %d with valid options=%v: %s", beginRec.Code, json.Valid(beginRec.Body.Bytes()), beginRec.Body.String())
	}
	if err := protocol.FinishReplacement(ctx, "EU", recoveryBrowserHash("different-browser"), []byte(`{}`)); err == nil {
		t.Fatal("replacement ceremony accepted a different browser binding")
	}
	finishRequest := recoveryMutationRequest(http.MethodPost, "/recovery/replacement/finish", `not an attestation`)
	finishRequest.Host = "EU"
	finishRequest.Header.Set("Origin", "https://EU")
	finishRequest.AddCookie(browserCookie)
	finishRec := httptest.NewRecorder()
	operations.ServeHTTP(finishRec, finishRequest)
	if finishRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid WebAuthn attestation returned %d: %s", finishRec.Code, finishRec.Body.String())
	}
	alertLink := ""
	for _, field := range strings.Fields(mailer.bodies[0]) {
		if strings.HasPrefix(field, "https://") && strings.Contains(field, "cancel-confirmation") {
			alertLink = strings.TrimRight(field, ".,)")
			break
		}
	}
	parsedLink, err := url.Parse(alertLink)
	if err != nil || parsedLink.Query().Get("token") == "" {
		t.Fatalf("alert did not contain a cancellation link: %q (%v)", alertLink, err)
	}
	preview := httptest.NewRequest(http.MethodGet, "/recovery/cancel-confirmation?token="+url.QueryEscape(parsedLink.Query().Get("token")), nil)
	preview.Host = "EU"
	previewRec := httptest.NewRecorder()
	operations.ServeHTTP(previewRec, preview)
	if previewRec.Code != http.StatusOK || !strings.Contains(previewRec.Body.String(), "Cancel this recovery request") {
		t.Fatalf("cancellation preview returned %d: %s", previewRec.Code, previewRec.Body.String())
	}
	cancelBody, err := json.Marshal(map[string]string{"confirmation_token": parsedLink.Query().Get("token")})
	if err != nil {
		t.Fatal(err)
	}
	cancelRequest := recoveryMutationRequest(http.MethodPost, "/recovery/cancel-confirmation", string(cancelBody))
	cancelRequest.Host = "EU"
	cancelRequest.Header.Set("Origin", "https://EU")
	cancelRec := httptest.NewRecorder()
	operations.ServeHTTP(cancelRec, cancelRequest)
	if cancelRec.Code != http.StatusAccepted {
		t.Fatalf("cancel verified request before replacement returned %d: %s", cancelRec.Code, cancelRec.Body.String())
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE id=$1`, requestID).Scan(&public.State); err != nil || public.State != "canceled" {
		t.Fatalf("cancellation state=%q, err=%v", public.State, err)
	}
	secondBrowser := recoveryBrowserHash("second-browser-cookie")
	if err := protocol.Start(ctx, "EU", secondBrowser, email, ""); err != nil {
		t.Fatalf("start second request: %v", err)
	}
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var secondRequest pgtype.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM recovery_requests WHERE user_id=$1 AND region='EU' AND state='pending'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&secondRequest); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE recovery_request_contacts SET alert_accepted_at=now()-interval '16 minutes' WHERE request_id=$1`, secondRequest); err != nil {
		t.Fatal(err)
	}
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	secondCode := strings.Fields(strings.TrimSpace(strings.TrimPrefix(mailer.bodies[3], "Your Harbor recovery code is:")))[0]
	if err := protocol.VerifyProofs(ctx, "EU", secondBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: secondCode}}}); err != nil {
		t.Fatalf("verify second recovery request: %v", err)
	}
	options, err := protocol.BeginReplacement(ctx, "EU", secondBrowser)
	if err != nil {
		t.Fatalf("begin second replacement: %v", err)
	}
	var creation struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &creation); err != nil {
		t.Fatal(err)
	}
	attestation, err := forgeRuntimeRecoveryAttestation("example.test", "https://example.test", creation.PublicKey.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.FinishReplacement(ctx, "EU", secondBrowser, attestation); err != nil {
		t.Fatalf("finish bound WebAuthn replacement: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE id=$1`, secondRequest).Scan(&public.State); err != nil || public.State != "completed" {
		t.Fatalf("replacement request state=%q err=%v", public.State, err)
	}
	var credentialCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE user_id=$1 AND region='EU' AND type='passkey'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&credentialCount); err != nil || credentialCount != 1 {
		t.Fatalf("replacement credentials=%d err=%v", credentialCount, err)
	}
}
