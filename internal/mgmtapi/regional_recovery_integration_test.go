//go:build integration

package mgmtapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/workers"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type runtimeRecoveryMailCapture struct {
	to, subject, body string
	count             int
	bodies            []string
}

func (c *runtimeRecoveryMailCapture) SendMessage(_ context.Context, to, subject, body string) error {
	c.to, c.subject, c.body = to, subject, body
	c.count++
	c.bodies = append(c.bodies, body)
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

	protocol, err := NewRegionalRecoveryProtocol(pool, "EU", lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	protocol.WithRecoveryCancellationURL("https://harbor.example/recovery/cancel-confirmation")
	server := newTestServer(nil).WithRecoveryProtocol(protocol)
	start := recoveryMutationRequest(http.MethodPost, "/recovery/start", `{"email":"`+email+`"}`)
	start.Host = "EU"
	start.Header.Set("Origin", "https://EU")
	startRec := httptest.NewRecorder()
	server.PostRecoveryStart(startRec, start)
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
	server.GetRecoveryStatus(statusRec, status)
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
	server.PostRecoveryProof(wrongRec, wrongRequest)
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
	server.PostRecoveryProof(proofRec, proofRequest)
	if proofRec.Code != http.StatusOK {
		t.Fatalf("proof returned %d: %s", proofRec.Code, proofRec.Body.String())
	}
	status = httptest.NewRequest(http.MethodGet, "/recovery/status", nil)
	status.Host = "EU"
	status.AddCookie(browserCookie)
	statusRec = httptest.NewRecorder()
	server.GetRecoveryStatus(statusRec, status)
	if err := json.Unmarshal(statusRec.Body.Bytes(), &public); err != nil || public.State != "verified" {
		t.Fatalf("verified status=%s, err=%v", statusRec.Body.String(), err)
	}

	var requestCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM recovery_requests WHERE user_id=$1 AND region='EU' AND state='verified'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&requestCount); err != nil || requestCount != 1 {
		t.Fatalf("persisted requests=%d, err=%v", requestCount, err)
	}
}
