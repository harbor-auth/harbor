//go:build integration

package clients_test

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/harbor-auth/harbor/internal/clients"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

func businessDecisionPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		t.Fatal("TEST_DATABASE_URL or DATABASE_URL is required for business decision ordering")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "business_decision_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		admin.Close()
	})
	files, err := filepath.Glob("../../db/migrations/*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	for _, file := range files {
		sql, readErr := os.ReadFile(file)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, execErr := pool.Exec(ctx, string(sql)); execErr != nil {
			t.Fatalf("migration %s: %v", filepath.Base(file), execErr)
		}
	}
	return pool
}

func TestIntegrationVersionedBusinessRecoveryWithdrawalSameToken(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	q := db.New(pool)
	userID := uuid.New()
	const clientID = "business-client"
	const tokenID = "same-approved-token"
	_, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO relying_parties(client_id,name,sector_id,token_format,scopes_allowed) VALUES($1,'Business','business','jwt','{}')`, clientID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,policy_version,session_version,business_protected) VALUES($1,'EU','protected',1,1,true)`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,region,user_id,type,code_hash) VALUES($1,'EU',$2,'recovery_code',decode('03','hex'))`, uuid.New(), userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,1,$4)`, tokenID, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	store := clients.NewDBAccountSessionVersions(q)
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "record", true, 4); err != nil || !ok {
		t.Fatalf("record approval: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("MFA fallback code alone must not count as a backup: ready=%v err=%v", ready, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,region,user_id,type,secret) VALUES($1,'EU',$2,'totp',decode('05','hex'))`, uuid.New(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || !ready {
		t.Fatalf("active TOTP should qualify after approval, got ready=%v err=%v", ready, err)
	}
	_, err = pool.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id=$1 AND type='totp'`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash,salt) VALUES($1,decode('06','hex'),decode('07','hex'))`, userID)
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || !ready {
		t.Fatalf("confirmed saved account recovery codes should qualify, got ready=%v err=%v", ready, err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "invalidate", false, 5); err != nil || !ok {
		t.Fatalf("withdraw approval: accepted=%v err=%v", ok, err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "invalidate", false, 5); err != nil || !ok {
		t.Fatalf("retry withdrawal: accepted=%v err=%v", ok, err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "record", true, 4); err != nil || ok {
		t.Fatalf("lower version approval must be rejected: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("expected readiness denial after withdrawal, got ready=%v err=%v", ready, err)
	}
	var eligible bool
	if err := pool.QueryRow(ctx, `SELECT owner_eligible FROM business_recovery_eligibility WHERE token_id=$1`, tokenID).Scan(&eligible); err != nil || !eligible {
		t.Fatalf("immutable token approval was changed: eligible=%v err=%v", eligible, err)
	}
}
