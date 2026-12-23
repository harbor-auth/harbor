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
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/recoverymail"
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

type runtimeRecoveryTOTP struct{ factorID string }

func (v runtimeRecoveryTOTP) VerifyRecoveryTOTP(_ context.Context, _, code string) (string, int64, error) {
	if code != "654321" {
		return "", 0, errRecoveryOperationUnavailable
	}
	return v.factorID, 42, nil
}

func TestRecoveryBrowserBoundEndToEndIntegration(t *testing.T) {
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
	managementMux.Handle("/recovery/", NewRecoveryOperationsHandler(protocol, "EU", nil, proxyToken))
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
	browserHash := recoveryBrowserHash(browserCookie.Value)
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
	if _, err := protocol.BeginReplacement(ctx, "EU", browserHash); err == nil {
		t.Fatal("canceled browser-bound recovery request began passkey replacement")
	}
	if err := protocol.VerifyProofs(ctx, "EU", browserHash, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: proofCode}}}); err == nil {
		t.Fatal("canceled browser-bound recovery request accepted a previously valid proof")
	}
	secondStart := recoveryMutationRequest(http.MethodPost, "/recovery/start", `{"email":"`+email+`"}`)
	secondStart.Host = "EU"
	secondStart.Header.Set("Origin", "https://EU")
	secondStartRec := httptest.NewRecorder()
	operations.ServeHTTP(secondStartRec, secondStart)
	if secondStartRec.Code != http.StatusAccepted {
		t.Fatalf("start second browser-bound request returned %d: %s", secondStartRec.Code, secondStartRec.Body.String())
	}
	var secondBrowserCookie *http.Cookie
	for _, cookie := range secondStartRec.Result().Cookies() {
		if cookie.Name == RecoveryBrowserCookieName {
			secondBrowserCookie = cookie
		}
	}
	if secondBrowserCookie == nil {
		t.Fatal("second recovery start did not set browser binding cookie")
	}
	secondBrowser := recoveryBrowserHash(secondBrowserCookie.Value)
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
	beginRequest = recoveryMutationRequest(http.MethodPost, "/recovery/replacement/begin", `{}`)
	beginRequest.Host = "EU"
	beginRequest.Header.Set("Origin", "https://EU")
	beginRequest.AddCookie(secondBrowserCookie)
	beginRec = httptest.NewRecorder()
	operations.ServeHTTP(beginRec, beginRequest)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("begin second replacement returned %d: %s", beginRec.Code, beginRec.Body.String())
	}
	var creation struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(beginRec.Body.Bytes(), &creation); err != nil {
		t.Fatal(err)
	}
	attestation, err := forgeRuntimeRecoveryAttestation("example.test", "https://example.test", creation.PublicKey.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	validFinishRequest := recoveryMutationRequest(http.MethodPost, "/recovery/replacement/finish", string(attestation))
	validFinishRequest.Host = "EU"
	validFinishRequest.Header.Set("Origin", "https://EU")
	validFinishRequest.AddCookie(secondBrowserCookie)
	validFinishRec := httptest.NewRecorder()
	operations.ServeHTTP(validFinishRec, validFinishRequest)
	if validFinishRec.Code != http.StatusOK {
		t.Fatalf("finish bound WebAuthn replacement returned %d: %s", validFinishRec.Code, validFinishRec.Body.String())
	}
	clearedBrowserCookie := false
	for _, cookie := range validFinishRec.Result().Cookies() {
		if cookie.Name == RecoveryBrowserCookieName && cookie.MaxAge < 0 {
			clearedBrowserCookie = true
		}
	}
	if !clearedBrowserCookie {
		t.Fatal("successful browser-bound replacement did not clear recovery cookie")
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE id=$1`, secondRequest).Scan(&public.State); err != nil || public.State != "completed" {
		t.Fatalf("replacement request state=%q err=%v", public.State, err)
	}
	var credentialCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE user_id=$1 AND region='EU' AND type='passkey'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&credentialCount); err != nil || credentialCount != 1 {
		t.Fatalf("replacement credentials=%d err=%v", credentialCount, err)
	}
	replayRequest := recoveryMutationRequest(http.MethodPost, "/recovery/replacement/finish", string(attestation))
	replayRequest.Host = "EU"
	replayRequest.Header.Set("Origin", "https://EU")
	replayRequest.AddCookie(secondBrowserCookie)
	replayRec := httptest.NewRecorder()
	operations.ServeHTTP(replayRec, replayRequest)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed browser-bound replacement returned %d, want 401: %s", replayRec.Code, replayRec.Body.String())
	}
	if _, err := protocol.BeginReplacement(ctx, "EU", secondBrowser); err == nil {
		t.Fatal("completed recovery request began another replacement ceremony")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE user_id=$1 AND region='EU' AND type='passkey'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&credentialCount); err != nil || credentialCount != 1 {
		t.Fatalf("replayed replacement changed credential count to %d err=%v", credentialCount, err)
	}
}

func TestMFARemovalKeepsRecoveryStateConsistentIntegration(t *testing.T) {
	ctx := context.Background()
	dsn := requiredIntegrationDatabaseURL(t)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "mfa_remove_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, dropErr := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); dropErr != nil {
			t.Errorf("drop isolated integration schema: %v", dropErr)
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
		contents, readErr := os.ReadFile(migration)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, err = pool.Exec(ctx, string(contents)); err != nil {
			t.Fatalf("apply %s: %v", migration, err)
		}
	}

	userID, factorID, contactID, requestID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,recovery_authenticator_enabled) VALUES($1,'EU','protected',true)`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role) VALUES($1,$2,'EU',decode('03','hex'),decode('04','hex'),now(),'primary')`, contactID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,user_id,region,type,secret,used) VALUES($1,$2,'EU','totp',decode('01','hex'),true)`, factorID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_requests(id,user_id,region,browser_cookie_hash,policy_version,state,expires_at) VALUES($1,$2,'EU',decode('05','hex'),1,'pending',now()+interval '20 minutes')`, requestID, userID); err != nil {
		t.Fatal(err)
	}

	protocol, err := NewRegionalRecoveryProtocol(pool, "EU", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	server := newMFAServer(&fakeMFAService{}).WithOwnerRecovery(protocol).WithCallerSource(fakeCallerSource{userID: userID.String()})
	delete := func() *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		server.Routes(mux)
		req := httptest.NewRequest(http.MethodDelete, "/mfa/factors/"+factorID.String(), nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := delete(); rec.Code != http.StatusConflict {
		t.Fatalf("last recovery method removal status=%d, want 409", rec.Code)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash,salt) VALUES($1,decode('06','hex'),decode('07','hex'))`, userID); err != nil {
		t.Fatal(err)
	}
	lockedTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.New(lockedTx).LockRecoveryAccount(ctx, db.LockRecoveryAccountParams{UserID: pgtype.UUID{Bytes: userID, Valid: true}, Region: "EU"}); err != nil {
		_ = lockedTx.Rollback(ctx) //nolint:errcheck // cleanup after setup failure.
		t.Fatal(err)
	}
	deleteResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { deleteResult <- delete() }()
	time.Sleep(100 * time.Millisecond)
	if _, err = lockedTx.Exec(ctx, `UPDATE recovery_codes SET used_at=now() WHERE user_id=$1 AND used_at IS NULL`, userID); err != nil {
		_ = lockedTx.Rollback(ctx) //nolint:errcheck // cleanup after setup failure.
		t.Fatal(err)
	}
	if err = lockedTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := <-deleteResult; rec.Code != http.StatusConflict {
		t.Fatalf("concurrent removal after final code consumption status=%d, want 409", rec.Code)
	}
	var stillEnabled bool
	if err = pool.QueryRow(ctx, `SELECT recovery_authenticator_enabled FROM account_security_state WHERE user_id=$1`, userID).Scan(&stillEnabled); err != nil || !stillEnabled {
		t.Fatalf("failed removal changed recovery authenticator state: enabled=%v err=%v", stillEnabled, err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash,salt) VALUES($1,decode('08','hex'),decode('09','hex'))`, userID); err != nil {
		t.Fatal(err)
	}
	if rec := delete(); rec.Code != http.StatusNoContent {
		t.Fatalf("removal with remaining recovery code status=%d body=%s", rec.Code, rec.Body.String())
	}
	var factors int
	var enabled bool
	var policyVersion, sessionVersion int64
	var requestState string
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mfa_factors WHERE user_id=$1`, userID).Scan(&factors); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT recovery_authenticator_enabled,policy_version,session_version FROM account_security_state WHERE user_id=$1`, userID).Scan(&enabled, &policyVersion, &sessionVersion); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE id=$1`, requestID).Scan(&requestState); err != nil {
		t.Fatal(err)
	}
	if factors != 0 || enabled || policyVersion != 2 || sessionVersion != 2 || requestState != "canceled" {
		t.Fatalf("post-removal state factors=%d enabled=%v policy=%d session=%d request=%q", factors, enabled, policyVersion, sessionVersion, requestState)
	}
}

func TestBusinessRecoveryMixedProofsAndDelayedEmailPairIntegration(t *testing.T) {
	ctx := context.Background()
	dsn := requiredIntegrationDatabaseURL(t)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "business_recovery_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	seedBusinessAccount := func(email string, withTOTP bool) (uuid.UUID, uuid.UUID, string) {
		t.Helper()
		userID, factorID := uuid.New(), uuid.New()
		primary, backup := email, "backup-"+email
		primaryHash := hmac.New(sha256.New, lookupKey)
		_, _ = primaryHash.Write([]byte("harbor-signup-v1:identifier:EU:email\x00" + primary))
		backupHash := hmac.New(sha256.New, lookupKey)
		_, _ = backupHash.Write([]byte("harbor-signup-v1:identifier:EU:email\x00" + backup))
		primaryAddress, e := recoverymail.Encrypt(lookupKey, "EU", recoverymail.Payload{To: primary, Subject: "Recovery contact", Body: "Primary recovery contact."})
		if e != nil {
			t.Fatal(e)
		}
		backupAddress, e := recoverymail.Encrypt(lookupKey, "EU", recoverymail.Payload{To: backup, Subject: "Recovery contact", Body: "Backup recovery contact."})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret)
			VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO account_identifiers(user_id,region,kind,lookup_hash,encrypted_value)
			VALUES($1,'EU','email',$2,decode('03','hex'))`, userID, primaryHash.Sum(nil)); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,business_protected)
			VALUES($1,'EU','business_two_email',true)`, userID); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role)
			VALUES($1,$2,'EU',$3,$4,now(),'primary'),($5,$2,'EU',$6,$7,now(),'backup')`,
			uuid.New(), userID, primaryHash.Sum(nil), primaryAddress, uuid.New(), backupHash.Sum(nil), backupAddress); e != nil {
			t.Fatal(e)
		}
		if withTOTP {
			if _, e = pool.Exec(ctx, `INSERT INTO mfa_factors(id,user_id,region,type,secret,used) VALUES($1,$2,'EU','totp',decode('01','hex'),true)`, factorID, userID); e != nil {
				t.Fatal(e)
			}
			if _, e = pool.Exec(ctx, `UPDATE account_security_state SET recovery_authenticator_enabled=true WHERE user_id=$1 AND region='EU'`, userID); e != nil {
				t.Fatal(e)
			}
		}
		return userID, factorID, primary
	}
	seedProtectedPersonal := func(email string) (uuid.UUID, uuid.UUID) {
		t.Helper()
		userID, factorID := uuid.New(), uuid.New()
		primary := email
		lookup := hmac.New(sha256.New, lookupKey)
		_, _ = lookup.Write([]byte("harbor-signup-v1:identifier:EU:email\x00" + primary))
		address, e := recoverymail.Encrypt(lookupKey, "EU", recoverymail.Payload{To: primary, Subject: "Recovery contact", Body: "Primary recovery contact."})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO account_identifiers(user_id,region,kind,lookup_hash,encrypted_value) VALUES($1,'EU','email',$2,decode('03','hex'))`, userID, lookup.Sum(nil)); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,business_protected) VALUES($1,'EU','protected',false)`, userID); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role) VALUES($1,$2,'EU',$3,$4,now(),'primary')`, uuid.New(), userID, lookup.Sum(nil), address); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `INSERT INTO mfa_factors(id,user_id,region,type,secret,used) VALUES($1,$2,'EU','totp',decode('01','hex'),true)`, factorID, userID); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `UPDATE account_security_state SET recovery_authenticator_enabled=true WHERE user_id=$1 AND region='EU'`, userID); e != nil {
			t.Fatal(e)
		}
		return userID, factorID
	}

	protocol, err := NewRegionalRecoveryProtocol(pool, "EU", lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithRecoveryCancellationURL("https://harbor.example/recovery/cancel-confirmation")
	fasterUser, factorID, fasterEmail := seedBusinessAccount("mixed-"+uuid.NewString()+"@example.test", true)
	protocol.WithRecoveryTOTPProofVerifier(runtimeRecoveryTOTP{factorID: factorID.String()})
	mailer := &runtimeRecoveryMailCapture{}
	dispatcher, err := workers.NewEncryptedRecoveryMailDispatcher(lookupKey, mailer)
	if err != nil {
		t.Fatal(err)
	}
	mailStore, err := workers.NewDBRecoveryMailStore(db.New(pool), dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	mailWorker, err := workers.NewRecoveryMailWorker(mailStore, "EU", 20)
	if err != nil {
		t.Fatal(err)
	}
	scheduler, err := workers.NewDBRecoveryMailCodeScheduler(pool, lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	mailWorker.WithScheduler(scheduler)
	start := func(email, recoveryEmail, mode string) string {
		t.Helper()
		browser := recoveryBrowserHash(uuid.NewString())
		if err := protocol.Start(ctx, "EU", browser, email, recoveryEmail, mode); err != nil {
			t.Fatalf("start business recovery without resubmitting backup email: %v", err)
		}
		if err := mailWorker.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if err := mailWorker.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		return browser
	}
	proofCodeFor := func(email string, after int) string {
		t.Helper()
		for i := after; i < len(mailer.recipients); i++ {
			if mailer.recipients[i] != email || !strings.Contains(mailer.bodies[i], "Your Harbor recovery code is:") {
				continue
			}
			code := strings.TrimSpace(strings.TrimPrefix(mailer.bodies[i], "Your Harbor recovery code is:"))
			return strings.Fields(code)[0]
		}
		t.Fatalf("no captured recovery code for %s: recipients=%v", email, mailer.recipients)
		return ""
	}
	cancellationTokenFor := func(email string, after int) string {
		t.Helper()
		for i := after; i < len(mailer.recipients); i++ {
			if mailer.recipients[i] != email || !strings.Contains(mailer.bodies[i], "cancel-confirmation") {
				continue
			}
			for _, field := range strings.Fields(mailer.bodies[i]) {
				if !strings.HasPrefix(field, "https://") || !strings.Contains(field, "cancel-confirmation") {
					continue
				}
				link, err := url.Parse(strings.TrimRight(field, ".,)"))
				if err != nil {
					t.Fatal(err)
				}
				if token := link.Query().Get("token"); token != "" {
					return token
				}
			}
		}
		t.Fatalf("no cancellation link for %s: recipients=%v", email, mailer.recipients)
		return ""
	}
	fastMailOffset := len(mailer.recipients)
	fastBrowser := start(fasterEmail, "", "immediate_mixed")
	if mailer.count != 3 {
		t.Fatalf("immediate mixed recovery should send two alerts and only the selected inbox code: count=%d recipients=%v", mailer.count, mailer.recipients)
	}
	fasterBackup := "backup-" + fasterEmail
	primaryCode := proofCodeFor(fasterEmail, 0)
	for i := 0; i < mailer.count; i++ {
		if mailer.recipients[i] == fasterBackup && strings.Contains(mailer.bodies[i], "Your Harbor recovery code is:") {
			t.Fatal("immediate mixed recovery sent an unnecessary second inbox code")
		}
	}
	fastUserID := pgtype.UUID{Bytes: fasterUser, Valid: true}
	if err := protocol.VerifyProofs(ctx, "EU", fastBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: primaryCode}}}); err == nil {
		t.Fatal("business recovery accepted one inbox")
	}
	if err := protocol.VerifyProofs(ctx, "EU", fastBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: primaryCode}, {Method: "email", Code: "not-delivered"}}}); err == nil {
		t.Fatal("business recovery accepted both inboxes before the hold")
	}
	var consumed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM recovery_request_contacts WHERE user_id=$1 AND code_consumed_at IS NOT NULL`, fastUserID).Scan(&consumed); err != nil || consumed != 0 {
		t.Fatalf("early rejected email proofs consumed codes: %d %v", consumed, err)
	}
	if err := protocol.VerifyProofs(ctx, "EU", fastBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: primaryCode}, {Method: "totp", Code: "654321"}}}); err != nil {
		t.Fatalf("email plus authenticator did not recover immediately: %v", err)
	}
	if err := protocol.ConfirmCancellation(ctx, "EU", cancellationTokenFor(fasterBackup, fastMailOffset)); err != nil {
		t.Fatalf("could not cancel the immediate request before replacement: %v", err)
	}

	// Reuse the same protected owner and enrolled authenticator to prove that
	// choosing delayed email does not inherit the early mixed-path delivery.
	dualUser, dualEmail := fasterUser, fasterEmail
	dualMailOffset := len(mailer.recipients)
	dualBrowser := start(dualEmail, "", "delayed_email")
	dualBackup := "backup-" + dualEmail
	if proofCodeSentTo(mailer, dualEmail, dualMailOffset) || proofCodeSentTo(mailer, dualBackup, dualMailOffset) {
		t.Fatal("delayed owner request sent codes before the 15-minute hold")
	}
	dualUserID := pgtype.UUID{Bytes: dualUser, Valid: true}
	if err := protocol.VerifyProofs(ctx, "EU", dualBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: "not-delivered"}, {Method: "email", Code: "not-delivered"}}}); err == nil {
		t.Fatal("two-email business recovery skipped its 15-minute hold")
	}
	if _, err := pool.Exec(ctx, `UPDATE recovery_request_contacts rc SET alert_accepted_at=CASE WHEN c.role='primary' THEN now()-interval '16 minutes' ELSE now()-interval '10 minutes' END
		FROM recovery_contacts c WHERE rc.user_id=$1 AND c.id=rc.contact_id`, dualUserID); err != nil {
		t.Fatal(err)
	}
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if proofCodeSentTo(mailer, dualEmail, dualMailOffset) || proofCodeSentTo(mailer, dualBackup, dualMailOffset) {
		t.Fatal("delayed owner request ignored the later alert acceptance")
	}
	if _, err := pool.Exec(ctx, `UPDATE recovery_request_contacts SET alert_accepted_at=now()-interval '16 minutes' WHERE user_id=$1`, dualUserID); err != nil {
		t.Fatal(err)
	}
	if err := mailWorker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	dualPrimaryCode := proofCodeFor(dualEmail, dualMailOffset)
	dualBackupCode := proofCodeFor(dualBackup, dualMailOffset)
	var codeExpiry time.Time
	if err := pool.QueryRow(ctx, `SELECT min(rc.code_expires_at) FROM recovery_request_contacts rc WHERE rc.request_id=(SELECT id FROM recovery_requests WHERE user_id=$1 ORDER BY started_at DESC LIMIT 1)`, dualUserID).Scan(&codeExpiry); err != nil {
		t.Fatal(err)
	}
	if time.Until(codeExpiry) < 9*time.Minute {
		t.Fatalf("delayed codes did not receive their full 10-minute lifetime: remaining=%s", time.Until(codeExpiry))
	}
	if err := protocol.VerifyProofs(ctx, "EU", dualBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: dualPrimaryCode}, {Method: "email", Code: dualBackupCode}}}); err != nil {
		t.Fatalf("two distinct inbox proofs failed after the hold: %v", err)
	}
	if err := protocol.ConfirmCancellation(ctx, "EU", cancellationTokenFor(dualBackup, dualMailOffset)); err != nil {
		t.Fatalf("backup inbox could not cancel after proof and before replacement: %v", err)
	}
	var dualState string
	if err := pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE user_id=$1`, dualUserID).Scan(&dualState); err != nil || dualState != "canceled" {
		t.Fatalf("backup inbox cancellation state=%q err=%v", dualState, err)
	}
	cancelUser, _, cancelEmail := seedBusinessAccount("cancel-"+uuid.NewString()+"@example.test", false)
	cancelMailOffset := len(mailer.recipients)
	start(cancelEmail, "", "delayed_email")
	if err := protocol.ConfirmCancellation(ctx, "EU", cancellationTokenFor(cancelEmail, cancelMailOffset)); err != nil {
		t.Fatalf("primary inbox could not cancel a pending business request: %v", err)
	}
	var cancelState string
	if err := pool.QueryRow(ctx, `SELECT state FROM recovery_requests WHERE user_id=$1`, pgtype.UUID{Bytes: cancelUser, Valid: true}).Scan(&cancelState); err != nil || cancelState != "canceled" {
		t.Fatalf("primary inbox cancellation state=%q err=%v", cancelState, err)
	}

	_, backupFactor, backupEmail := seedBusinessAccount("either-"+uuid.NewString()+"@example.test", true)
	protocol.WithRecoveryTOTPProofVerifier(runtimeRecoveryTOTP{factorID: backupFactor.String()})
	backupMailOffset := len(mailer.recipients)
	backupBrowser := start(backupEmail, "backup-"+backupEmail, "immediate_mixed")
	backupInboxCode := proofCodeFor("backup-"+backupEmail, backupMailOffset)
	if err := protocol.VerifyProofs(ctx, "EU", backupBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: backupInboxCode}, {Method: "totp", Code: "654321"}}}); err != nil {
		t.Fatalf("backup inbox plus authenticator did not recover immediately: %v", err)
	}
	seedSavedCode := func(userID uuid.UUID) string {
		t.Helper()
		codes, err := identity.NewRecoveryManager().GenerateCodes(1)
		if err != nil {
			t.Fatal(err)
		}
		code := codes[0]
		if _, err := pool.Exec(ctx, `INSERT INTO recovery_codes(id,user_id,code_hash,salt) VALUES($1,$2,$3,$4)`, uuid.New(), userID, code.Hash, code.Salt); err != nil {
			t.Fatal(err)
		}
		return code.Plaintext
	}
	savedUser, _, savedEmail := seedBusinessAccount("saved-"+uuid.NewString()+"@example.test", true)
	savedCode := seedSavedCode(savedUser)
	savedMailOffset := len(mailer.recipients)
	savedBrowser := start(savedEmail, "", "immediate_mixed")
	savedEmailCode := proofCodeFor(savedEmail, savedMailOffset)
	if err := protocol.VerifyProofs(ctx, "EU", savedBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: savedEmailCode}, {Method: "recovery_code", Code: savedCode}}}); err != nil {
		t.Fatalf("email plus saved account code did not recover immediately: %v", err)
	}

	appUser, appFactor, appEmail := seedBusinessAccount("app-code-"+uuid.NewString()+"@example.test", true)
	protocol.WithRecoveryTOTPProofVerifier(runtimeRecoveryTOTP{factorID: appFactor.String()})
	appSavedCode := seedSavedCode(appUser)
	appMailOffset := len(mailer.recipients)
	appBrowser := start(appEmail, "", "immediate_local")
	if proofCodeSentTo(mailer, appEmail, appMailOffset) || proofCodeSentTo(mailer, "backup-"+appEmail, appMailOffset) {
		t.Fatal("authenticator plus saved account code recovery sent an inbox code")
	}
	if err := protocol.VerifyProofs(ctx, "EU", appBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "recovery_code", Code: appSavedCode}, {Method: "totp", Code: "654321"}}}); err != nil {
		t.Fatalf("saved account code plus authenticator did not recover immediately: %v", err)
	}

	personalEmail := "protected-" + uuid.NewString() + "@example.test"
	_, personalFactor := seedProtectedPersonal(personalEmail)
	protocol.WithRecoveryTOTPProofVerifier(runtimeRecoveryTOTP{factorID: personalFactor.String()})
	personalMailOffset := len(mailer.recipients)
	personalBrowser := start(personalEmail, "", "immediate_mixed")
	personalEmailCode := proofCodeFor(personalEmail, personalMailOffset)
	if err := protocol.VerifyProofs(ctx, "EU", personalBrowser, RecoveryProofSubmission{Proofs: []RecoveryProof{{Method: "email", Code: personalEmailCode}, {Method: "totp", Code: "654321"}}}); err != nil {
		t.Fatalf("protected personal email plus authenticator did not recover immediately: %v", err)
	}
}

func proofCodeSentTo(capture *runtimeRecoveryMailCapture, email string, from int) bool {
	for i := from; i < len(capture.recipients); i++ {
		if capture.recipients[i] == email && strings.Contains(capture.bodies[i], "Your Harbor recovery code is:") {
			return true
		}
	}
	return false
}
