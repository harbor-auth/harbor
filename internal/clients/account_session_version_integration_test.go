//go:build integration

package clients_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/harbor-auth/harbor/internal/clients"
	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIntegrationBrowserSessionVersionRejectsRetiredPasskey(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	userID := uuid.New()
	credentialID := []byte("browser-test-passkey")
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret)
 VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,region,user_id,type,webauthn_pubkey,webauthn_cred_id)
 VALUES($1,'EU',$2,'passkey',decode('01','hex'),$3)`, uuid.New(), userID, credentialID); err != nil {
		t.Fatal(err)
	}
	store := clients.NewDBAccountSessionVersions(db.New(pool))
	if version, err := store.BrowserSessionVersion(ctx, userID.String(), credentialID); err != nil || version != 1 {
		t.Fatalf("live passkey browser version = %d, %v", version, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM credentials WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.BrowserSessionVersion(ctx, userID.String(), credentialID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("retired passkey should never bind a new session: %v", err)
	}
}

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
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "record", false, 5); err != nil || ok {
		t.Fatalf("same token cannot record a conflicting denial: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("MFA fallback code alone must not count as a backup: ready=%v err=%v", ready, err)
	}
	_, err = pool.Exec(ctx, `UPDATE account_security_state SET recovery_authenticator_enabled=true WHERE user_id=$1`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,region,user_id,type,secret) VALUES($1,'EU',$2,'totp',decode('05','hex'))`, uuid.New(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("pending TOTP must not qualify: ready=%v err=%v", ready, err)
	}
	_, err = pool.Exec(ctx, `UPDATE mfa_factors SET used=true WHERE user_id=$1 AND type='totp'`, userID)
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
	const nonOwnerToken = "current-non-owner-token"
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,1,$4)`, nonOwnerToken, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, nonOwnerToken, clientID, "EU", "record", false, 5); err != nil || !ok {
		t.Fatalf("explicit non-owner decision should be accepted: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, nonOwnerToken, clientID, "EU"); err != nil || !ready {
		t.Fatalf("current non-owner token with confirmed recovery codes should be ready: ready=%v err=%v", ready, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("older owner approval must not survive newer non-owner decision: ready=%v err=%v", ready, err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "invalidate", false, 6); err != nil || !ok {
		t.Fatalf("withdraw approval: accepted=%v err=%v", ok, err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "invalidate", false, 6); err != nil || !ok {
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
	if expired, err := store.BusinessApprovalExpired(ctx, tokenID, clientID, "EU"); err != nil || expired {
		t.Fatalf("live approved token is not terminal: expired=%v err=%v", expired, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE account_security_state SET session_version=2 WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	if expired, err := store.BusinessApprovalExpired(ctx, tokenID, clientID, "EU"); err != nil || !expired {
		t.Fatalf("stale bound approval should be terminal: expired=%v err=%v", expired, err)
	}
	if expired, err := store.BusinessApprovalExpired(ctx, "unknown-token", clientID, "EU"); err != nil || expired {
		t.Fatalf("unknown token must not be terminal: expired=%v err=%v", expired, err)
	}
}

func TestIntegrationReplacingPendingRecoveryContactClearsVerification(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	q := db.New(pool)
	userID := uuid.New()
	_, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,policy_version,session_version) VALUES($1,'EU','email',1,1)`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role) VALUES($1,$2,'EU',decode('01','hex'),decode('02','hex'),now(),'primary')`, uuid.New(), userID)
	if err != nil {
		t.Fatal(err)
	}
	oldID := uuid.New()
	_, err = pool.Exec(ctx, `INSERT INTO pending_recovery_contacts(id,user_id,region,address_hash,address_encrypted,code_verifier,expires_at,verified_at) VALUES($1,$2,'EU',decode('03','hex'),decode('04','hex'),decode('05','hex'),now()+interval '1 hour',now())`, oldID, userID)
	if err != nil {
		t.Fatal(err)
	}
	newID := uuid.New()
	_, err = q.CreatePendingRecoveryContact(ctx, db.CreatePendingRecoveryContactParams{
		ID: pgtype.UUID{Bytes: newID, Valid: true}, UserID: pgtype.UUID{Bytes: userID, Valid: true}, Region: "EU",
		AddressHash: []byte{6}, AddressEncrypted: []byte{7}, CodeVerifier: []byte{8}, ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var gotID pgtype.UUID
	var verifiedAt pgtype.Timestamptz
	if err = pool.QueryRow(ctx, `SELECT id,verified_at FROM pending_recovery_contacts WHERE user_id=$1 AND region='EU'`, userID).Scan(&gotID, &verifiedAt); err != nil {
		t.Fatal(err)
	}
	if uuid.UUID(gotID.Bytes) != newID || verifiedAt.Valid {
		t.Fatalf("replacement pending contact must require its own verification: id=%s verified=%v", uuid.UUID(gotID.Bytes), verifiedAt.Valid)
	}
}

func TestIntegrationNonOwnerBusinessProtectionUsesFreshPasskeyIntent(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	q := db.New(pool)
	userID, factorID, intentID := uuid.New(), uuid.New(), uuid.New()
	const clientID = "business-client"
	const tokenID = "admin-setup-token"
	_, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO relying_parties(client_id,name,sector_id,token_format,scopes_allowed) VALUES($1,'Business','business','jwt','{}')`, clientID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,policy_version,session_version,business_protected) VALUES($1,'EU','email',1,1,false)`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,1,$4)`, tokenID, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	store := clients.NewDBAccountSessionVersions(q)
	if ok, err := store.RecordVersionedBusinessDecision(ctx, tokenID, clientID, "EU", "record", false, 1); err != nil || !ok {
		t.Fatalf("record Cloud-bound non-owner decision: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || ready {
		t.Fatalf("admin starts unready: ready=%v err=%v", ready, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO credentials(id,region,user_id,type,webauthn_pubkey,webauthn_cred_id) VALUES($1,'EU',$2,'passkey',decode('01','hex'),decode('11','hex'))`, uuid.New(), userID)
	if err == nil {
		_, err = pool.Exec(ctx, `INSERT INTO credentials(id,region,user_id,type,webauthn_pubkey,webauthn_cred_id) VALUES($1,'EU',$2,'passkey',decode('02','hex'),decode('12','hex'))`, uuid.New(), userID)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,region,user_id,type,secret,used) VALUES($1,'EU',$2,'totp',decode('03','hex'),true)`, factorID, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO recovery_settings_intents(id,user_id,region,session_id,webauthn_session_hash,factor_id,change_hash,owner_eligible,expires_at) VALUES($1,$2,'EU','session',decode('04','hex'),$3,decode('05','hex'),false,now()+interval '5 minutes')`, intentID, userID, factorID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := q.EnableRecoveryAuthenticator(ctx, db.EnableRecoveryAuthenticatorParams{UserID: pgtype.UUID{Bytes: userID, Valid: true}, Region: "EU", IntentID: pgtype.UUID{Bytes: intentID, Valid: true}, SessionID: "session", FactorID: pgtype.UUID{Bytes: factorID, Valid: true}})
	if err != nil || rows != 1 {
		t.Fatalf("fresh passkey intent should enable authenticator protection: rows=%d err=%v", rows, err)
	}
	var protected bool
	if err = pool.QueryRow(ctx, `SELECT business_protected FROM account_security_state WHERE user_id=$1`, userID).Scan(&protected); err != nil || !protected {
		t.Fatalf("non-owner protection should be enabled without owner rights: protected=%v err=%v", protected, err)
	}
	const freshToken = "admin-fresh-setup-token"
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,2,$4)`, freshToken, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.RecordVersionedBusinessDecision(ctx, freshToken, clientID, "EU", "record", false, 2); err != nil || !ok {
		t.Fatalf("fresh non-owner decision: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, freshToken, clientID, "EU"); err != nil || !ready {
		t.Fatalf("configured admin should become ready after fresh sign-in: ready=%v err=%v", ready, err)
	}
}

func TestIntegrationLegacyBusinessRecoveryReadinessWithoutDecisionHead(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	q := db.New(pool)
	userID := uuid.New()
	const clientID = "business-client"
	const tokenID = "legacy-cloud-token"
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
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,1,$4)`, tokenID, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO credentials(id,region,user_id,type,webauthn_pubkey,webauthn_cred_id) VALUES($1,'EU',$2,'passkey',decode('01','hex'),decode('11','hex'))`, uuid.New(), userID)
	if err == nil {
		_, err = pool.Exec(ctx, `INSERT INTO credentials(id,region,user_id,type,webauthn_pubkey,webauthn_cred_id) VALUES($1,'EU',$2,'passkey',decode('02','hex'),decode('12','hex'))`, uuid.New(), userID)
	}
	if err != nil {
		t.Fatal(err)
	}
	store := clients.NewDBAccountSessionVersions(q)
	if ok, err := store.RecordBusinessEligibility(ctx, tokenID, clientID, "EU", true); err != nil || !ok {
		t.Fatalf("legacy owner eligibility should remain insertable: accepted=%v err=%v", ok, err)
	}
	if ready, err := store.BusinessRecoveryReady(ctx, tokenID, clientID, "EU"); err != nil || !ready {
		t.Fatalf("legacy qualifying setup should remain ready without an ordered head: ready=%v err=%v", ready, err)
	}
}

func TestIntegrationLegacyOwnerCanEnableVerifiedTwoEmailWithoutDecisionHead(t *testing.T) {
	ctx := context.Background()
	pool := businessDecisionPool(t)
	q := db.New(pool)
	userID, intentID := uuid.New(), uuid.New()
	const clientID = "business-client"
	const tokenID = "legacy-owner-token"
	backupHash := []byte{9, 8, 7}
	_, err := pool.Exec(ctx, `INSERT INTO users(id,region,status,dek_wrapped,pairwise_secret) VALUES($1,'EU','active',decode('01','hex'),decode('02','hex'))`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO relying_parties(client_id,name,sector_id,token_format,scopes_allowed) VALUES($1,'Business','business','jwt','{}')`, clientID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_security_state(user_id,region,recovery_policy,policy_version,session_version,business_protected) VALUES($1,'EU','email',1,1,false)`, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role) VALUES($1,$2,'EU',decode('01','hex'),decode('02','hex'),now(),'primary'),($3,$2,'EU',$4,decode('03','hex'),now(),'backup')`, uuid.New(), userID, uuid.New(), backupHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at) VALUES($1,$2,'EU',$3,1,$4)`, tokenID, userID, clientID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	store := clients.NewDBAccountSessionVersions(q)
	if ok, err := store.RecordBusinessEligibility(ctx, tokenID, clientID, "EU", true); err != nil || !ok {
		t.Fatalf("legacy owner eligibility should be accepted: accepted=%v err=%v", ok, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO recovery_settings_intents(id,user_id,region,session_id,webauthn_session_hash,change_hash,owner_eligible,expires_at) VALUES($1,$2,'EU','session',decode('04','hex'),$3,true,now()+interval '5 minutes')`, intentID, userID, backupHash)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := q.EnableBusinessTwoEmailRecovery(ctx, db.EnableBusinessTwoEmailRecoveryParams{UserID: pgtype.UUID{Bytes: userID, Valid: true}, Region: "EU", IntentID: pgtype.UUID{Bytes: intentID, Valid: true}, SessionID: "session"})
	if err != nil || rows != 1 {
		t.Fatalf("verified legacy owner setup should activate safely: rows=%d err=%v", rows, err)
	}
	var policy string
	var protected bool
	if err = pool.QueryRow(ctx, `SELECT recovery_policy,business_protected FROM account_security_state WHERE user_id=$1`, userID).Scan(&policy, &protected); err != nil || policy != "business_two_email" || !protected {
		t.Fatalf("legacy activation result policy=%q protected=%v err=%v", policy, protected, err)
	}
}
