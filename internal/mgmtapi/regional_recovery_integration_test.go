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
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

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

	var requestCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM recovery_requests WHERE user_id=$1 AND region='EU' AND state='pending'`, pgtype.UUID{Bytes: userID, Valid: true}).Scan(&requestCount); err != nil || requestCount != 1 {
		t.Fatalf("persisted requests=%d, err=%v", requestCount, err)
	}
}
