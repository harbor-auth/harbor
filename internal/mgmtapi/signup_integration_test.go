//go:build integration

package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/harbor-auth/harbor/internal/clients"
	"github.com/harbor-auth/harbor/internal/crypto"
	"github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/identity"
	"github.com/harbor-auth/harbor/internal/recoverymail"
	"github.com/harbor-auth/harbor/internal/signup"
	"github.com/harbor-auth/harbor/internal/webauthn"
	"github.com/harbor-auth/harbor/internal/workers"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// Real SQL migrations, Redis/Lua, crypto, signup, and HTTP handlers. Only the
// external mail delivery boundary is captured; no authorization is stubbed.
type integrationMail struct{ code string }

func (m *integrationMail) SendCode(_ context.Context, _, code string) error {
	m.code = code
	return nil
}
func TestEmailSignupIntegration(t *testing.T) {
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, requiredIntegrationDatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "signup_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg, err := pgxpool.ParseConfig(requiredIntegrationDatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	paths, err := filepath.Glob("../../db/migrations/*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		sql, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	opts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		t.Fatal("REDIS_URL required", err)
	}
	rc := redis.NewClient(opts)
	defer func() {
		if err := rc.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err = rc.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	keys := crypto.NewUserKeyProvider(crypto.NewKMSKeyProvider(crypto.NewFakeKMSClient(),
		crypto.NewStaticKEKResolver(map[string]string{"EU": "signup-integration-eu"})), nil)
	identifiers := clients.NewDBIdentifierStore(pool, keys, crypto.NewCipher()).WithRecoveryLookupKey(bytes.Repeat([]byte{3}, 32))
	enroller := identity.NewEnroller(keys, crypto.NewCipher(), clients.NewDBUserPersister(q))
	mail := &integrationMail{}
	flow, err := signup.New(signup.NewRedisChallenges(rc), mail, keys, bytes.Repeat([]byte{3}, 32), enroller, identifiers)
	if err != nil {
		t.Fatal(err)
	}
	sessions := NewRedisEnrollmentSessionStore(rc)
	s, err := New(enroller, sessions, &fakeClientReg{}, testRegBaseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.WithEmailSignup(flow).WithSignupRegion("EU")
	email := "signup-" + uuid.NewString() + "@example.com"
	body, err := json.Marshal(map[string]string{"email": email, "region": "EU"})
	if err != nil {
		t.Fatal(err)
	}
	start := signupRequest(s, "/enroll", string(body))
	if start.Code != 202 {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	var count int
	if err = pool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&count); err != nil || count != 0 {
		t.Fatal("unverified user persisted", err)
	}
	done := signupRequest(s, "/enroll/verify", `{"code":"`+mail.code+`"}`, start.Result().Cookies()[0])
	if done.Code != 201 {
		t.Fatalf("verify: %d %s", done.Code, done.Body)
	}
	var result enrollResponse
	if err = json.Unmarshal(done.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	uid := pgtype.UUID{Bytes: uuid.MustParse(result.UserID), Valid: true}
	contacts, err := q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: uid, Region: "EU"})
	if err != nil || len(contacts) != 1 || contacts[0].Role != "primary" {
		t.Fatalf("verified signup recovery contact: %+v %v", contacts, err)
	}
	primary, err := recoverymail.Decrypt(bytes.Repeat([]byte{3}, 32), "EU", contacts[0].AddressEncrypted)
	if err != nil || primary.To != email {
		t.Fatalf("primary recovery address encryption: %+v %v", primary, err)
	}
	security, err := q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: uid, Region: "EU"})
	if err != nil || security.RecoveryPolicy != "email" {
		t.Fatalf("signup recovery policy: %+v %v", security, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE users SET status='active' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	if eligible, err := signupRecoverySkipEligible(ctx, pool, result.UserID, "EU"); err != nil || !eligible {
		t.Fatalf("active signup with verified primary was not eligible to skip saved codes: %v %v", eligible, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE recovery_contacts SET active=false WHERE user_id=$1 AND region='EU' AND role='primary'`, uid); err != nil {
		t.Fatal(err)
	}
	if eligible, err := signupRecoverySkipEligible(ctx, pool, result.UserID, "EU"); err != nil || eligible {
		t.Fatalf("signup without a verified primary was eligible to skip saved codes: %v %v", eligible, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE recovery_contacts SET active=true WHERE user_id=$1 AND region='EU' AND role='primary'`, uid); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE users SET status='pending' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}

	handle := uid.Bytes[:]
	user, err := webauthn.NewDBStore(q).WithAccountLabels(identifiers).GetUser(ctx, handle)
	if err != nil || user.WebAuthnName() != email || !user.RecoveryRequired() {
		t.Fatalf("label/recovery: %+v %v", user, err)
	}
	bundle, err := identity.NewExportBundler(q, q, q, q, keys, crypto.NewCipher()).WithIdentifiers(q).Assemble(ctx, result.UserID)
	if err != nil || len(bundle.Identifiers) != 1 || bundle.Identifiers[0].Value != email {
		t.Fatalf("export: %+v %v", bundle, err)
	}
	// A second verified signup cannot acquire the existing account, even pending.
	start = signupRequest(s, "/enroll", string(body))
	duplicate := signupRequest(s, "/enroll/verify", `{"code":"`+mail.code+`"}`, start.Result().Cookies()[0])
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d %s", duplicate.Code, duplicate.Body)
	}
	for _, c := range duplicate.Result().Cookies() {
		if c.Name == EnrollmentSessionCookieName {
			t.Fatal("duplicate minted authority")
		}
	}
	// Expired credential-free accounts can be safely replaced.
	if _, err = pool.Exec(ctx, "UPDATE users SET created_at=now()-interval '21 minutes' WHERE id=$1", uid); err != nil {
		t.Fatal(err)
	}
	next, err := enroller.EnrollIdentified(ctx, "EU", "email", email, flow.Lookup("EU", email), identifiers)
	if err != nil || next.UserID == result.UserID {
		t.Fatal("expired enrollment was not replaced", err)
	}
	// Active accounts are never replaced, regardless of age.
	if _, err = pool.Exec(ctx, "UPDATE users SET status='active',created_at=now()-interval '1 day' WHERE id=$1", next.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = enroller.EnrollIdentified(ctx, "EU", "email", email, flow.Lookup("EU", email), identifiers); !errors.Is(err, identity.ErrIdentifierExists) {
		t.Fatal("active account replaced", err)
	}
	// Concurrent verified requests for a fresh destination commit one user only.
	concurrentEmail := uuid.NewString() + "@example.com"
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := enroller.EnrollIdentified(ctx, "EU", "email", concurrentEmail, flow.Lookup("EU", concurrentEmail), identifiers)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, identity.ErrIdentifierExists) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent accounts: %d", successes)
	}
	if err = pool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&count); err != nil || count != 2 {
		t.Fatalf("partial transaction: users=%d %v", count, err)
	}
	// The normal erasure SQL also destroys lookup material, releasing the email.
	if err = q.EraseUserDEK(ctx, pgtype.UUID{Bytes: uuid.MustParse(next.UserID), Valid: true}); err != nil {
		t.Fatal(err)
	}
	rows, err := q.ListAccountIdentifiers(ctx, pgtype.UUID{Bytes: uuid.MustParse(next.UserID), Valid: true})
	if err != nil || len(rows) != 0 {
		t.Fatal("erasure retained identifier", err)
	}
	if _, err = enroller.EnrollIdentified(ctx, "EU", "email", email, flow.Lookup("EU", email), identifiers); err != nil {
		t.Fatal("erased identifier not released", err)
	}

	// Cleanup must preserve even an expired pending account if a credential exists.
	credentialEmail := uuid.NewString() + "@example.com"
	pending, err := enroller.EnrollIdentified(ctx, "EU", "email", credentialEmail, flow.Lookup("EU", credentialEmail), identifiers)
	if err != nil {
		t.Fatal(err)
	}
	pendingID := uuid.MustParse(pending.UserID)
	credentialStore := webauthn.NewDBStore(q).WithPool(pool)
	if err = credentialStore.AddCredential(ctx, pendingID[:], gowebauthn.Credential{ID: []byte(uuid.NewString()), PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, "UPDATE users SET created_at=now()-interval '1 day' WHERE id=$1", pending.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = enroller.EnrollIdentified(ctx, "EU", "email", credentialEmail, flow.Lookup("EU", credentialEmail), identifiers); !errors.Is(err, identity.ErrIdentifierExists) {
		t.Fatal("credential-bearing pending account replaced", err)
	}
	// Race first-passkey activation against cleanup. Exactly one ownership wins;
	// activation must never leave a credential attached to a deleted account.
	for range 8 {
		email := uuid.NewString() + "@example.com"
		old, err := enroller.EnrollIdentified(ctx, "EU", "email", email, flow.Lookup("EU", email), identifiers)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, "UPDATE users SET created_at=now()-interval '1 day' WHERE id=$1", old.UserID); err != nil {
			t.Fatal(err)
		}
		id := uuid.MustParse(old.UserID)
		startRace := make(chan struct{})
		activated := make(chan error, 1)
		go func() {
			<-startRace
			activated <- credentialStore.AddCredentialAndActivateUser(ctx, id[:], gowebauthn.Credential{ID: []byte(uuid.NewString()), PublicKey: []byte{1}})
		}()
		close(startRace)
		replacement, replaceErr := enroller.EnrollIdentified(ctx, "EU", "email", email, flow.Lookup("EU", email), identifiers)
		activationErr := <-activated
		if activationErr == nil {
			if !errors.Is(replaceErr, identity.ErrIdentifierExists) {
				t.Fatalf("activated account replaced: %v", replaceErr)
			}
			row, err := q.GetUser(ctx, pgtype.UUID{Bytes: id, Valid: true})
			if err != nil || row.Status != "active" {
				t.Fatal("active account lost", err)
			}
		} else if replaceErr != nil || replacement.UserID == old.UserID {
			t.Fatalf("neither race contender won: activation=%v replacement=%v", activationErr, replaceErr)
		}
	}
	ownerEmail := "owner-" + uuid.NewString() + "@example.com"
	ownerBody, err := json.Marshal(map[string]string{"email": ownerEmail, "region": "EU"})
	if err != nil {
		t.Fatal(err)
	}
	ownerStart := signupRequest(s, "/enroll", string(ownerBody))
	if ownerStart.Code != 202 {
		t.Fatalf("owner signup start: %d %s", ownerStart.Code, ownerStart.Body)
	}
	ownerDone := signupRequest(s, "/enroll/verify", `{"code":"`+mail.code+`"}`, ownerStart.Result().Cookies()[0])
	if ownerDone.Code != 201 {
		t.Fatalf("owner signup verify: %d %s", ownerDone.Code, ownerDone.Body)
	}
	var ownerResult enrollResponse
	if err = json.Unmarshal(ownerDone.Body.Bytes(), &ownerResult); err != nil {
		t.Fatal(err)
	}
	ownerUID := pgtype.UUID{Bytes: uuid.MustParse(ownerResult.UserID), Valid: true}
	// This account is active after its first passkey ceremony.
	if _, err = pool.Exec(ctx, `UPDATE users SET status='active' WHERE id=$1`, ownerUID); err != nil {
		t.Fatal(err)
	}
	ownerProtocol, err := NewRegionalRecoveryProtocol(pool, "EU", bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ownerProtocol.WithPrimaryContactEnsurer(identifiers)
	_, signingKey, passkeyID, passkeyPublicKey, err := forgeRuntimeRecoveryCredential("example.test", "https://example.test", "settings-credential")
	if err != nil {
		t.Fatal(err)
	}
	credentialStore = webauthn.NewDBStore(q).WithPool(pool)
	if err = credentialStore.AddCredential(ctx, ownerUID.Bytes[:], gowebauthn.Credential{ID: passkeyID, PublicKey: passkeyPublicKey, Authenticator: gowebauthn.Authenticator{AAGUID: make([]byte, 16)}}); err != nil {
		t.Fatalf("install test passkey: %v", err)
	}
	passkeySessions := webauthn.NewRedisSessionStore(rc, 5*time.Minute)
	passkeyService, err := webauthn.NewService(webauthn.Config{RPID: "example.test", RPDisplayName: "Harbor", RPOrigins: []string{"https://example.test"}}, credentialStore, passkeySessions)
	if err != nil {
		t.Fatal(err)
	}
	ownerProtocol.WithOwnerSettingsPasskeys(passkeyService)
	ownerServer, err := New(enroller, sessions, &fakeClientReg{}, testRegBaseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ownerServer.WithOwnerRecovery(ownerProtocol).WithCallerSource(fakeCallerSessionSource{fakeCallerSource: fakeCallerSource{userID: ownerResult.UserID}, sessionID: "owner-session"})
	ownerMux := http.NewServeMux()
	ownerServer.Routes(ownerMux)
	ownerHTTP := httptest.NewServer(ownerMux)
	defer ownerHTTP.Close()
	callOwner := func(mux *http.ServeMux, path string, body []byte, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://example.test"+path, bytes.NewReader(body))
		req.Host = "example.test"
		req.Header.Set("Origin", "https://example.test")
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	backupAddress := "backup-" + uuid.NewString() + "@example.com"
	addressBody, err := json.Marshal(map[string]string{"address": backupAddress})
	if err != nil {
		t.Fatal(err)
	}
	addressResponse := callOwner(ownerMux, "/security/recovery/contact", addressBody, nil)
	if addressResponse.Code != http.StatusAccepted {
		t.Fatalf("start second address: %d %s", addressResponse.Code, addressResponse.Body)
	}
	var challenge struct {
		ID string `json:"challenge_id"`
	}
	if err = json.Unmarshal(addressResponse.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	mailCapture := &runtimeRecoveryMailCapture{}
	dispatcher, err := workers.NewEncryptedRecoveryMailDispatcher(bytes.Repeat([]byte{3}, 32), mailCapture)
	if err != nil {
		t.Fatal(err)
	}
	mailStore, err := workers.NewDBRecoveryMailStore(q, dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := workers.NewRecoveryMailWorker(mailStore, "EU", 10)
	if err != nil {
		t.Fatal(err)
	}
	if err = worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	codeMatch := regexp.MustCompile(`\b([0-9]{8})\b`).FindStringSubmatch(mailCapture.body)
	if mailCapture.count != 1 || mailCapture.to == email || len(codeMatch) != 2 {
		t.Fatalf("verification mail not delivered to second inbox: %+v", mailCapture)
	}
	verifyBody, err := json.Marshal(map[string]string{"challenge_id": challenge.ID, "code": codeMatch[1]})
	if err != nil {
		t.Fatal(err)
	}
	verifyResponse := callOwner(ownerMux, "/security/recovery/contact/verify", verifyBody, nil)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("verify second address: %d %s", verifyResponse.Code, verifyResponse.Body)
	}
	contacts, err = q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: ownerUID, Region: "EU"})
	if err != nil || len(contacts) != 1 {
		t.Fatalf("verified address became active before passkey confirmation: %+v %v", contacts, err)
	}
	security, err = q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: ownerUID, Region: "EU"})
	if err != nil || security.RecoveryPolicy != "email" {
		t.Fatalf("address verification changed owner policy: %+v %v", security, err)
	}
	replayResponse := callOwner(ownerMux, "/security/recovery/contact/verify", verifyBody, nil)
	if replayResponse.Code == http.StatusOK {
		t.Fatal("second inbox challenge replay succeeded")
	}
	intentBody, err := json.Marshal(map[string]string{"challenge_id": challenge.ID})
	if err != nil {
		t.Fatal(err)
	}
	ineligible := callOwner(ownerMux, "/security/recovery/owner/assertion/begin", intentBody, nil)
	if ineligible.Code != http.StatusForbidden {
		t.Fatalf("ineligible owner confirmation = %d, want 403: %s", ineligible.Code, ineligible.Body)
	}
	clientID := "owner-settings-business-client"
	if _, err = pool.Exec(ctx, `INSERT INTO relying_parties(client_id,name,sector_id,token_format) VALUES($1,'Owner settings test','owner-settings','jwt')`, clientID); err != nil {
		t.Fatal(err)
	}
	tokens := clients.NewDBAccountSessionVersions(q)
	oldVersion, err := tokens.CurrentSessionVersion(ctx, ownerResult.UserID, "EU")
	if err != nil {
		t.Fatal(err)
	}
	if err = tokens.BindAccessToken(ctx, "old-owner-token", ownerResult.UserID, "EU", clientID, oldVersion, time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := tokens.RecordBusinessEligibility(ctx, "old-owner-token", clientID, "EU", true); err != nil || !ok {
		t.Fatalf("record current owner eligibility: %v %v", ok, err)
	}
	beginAssertion := func() *httptest.ResponseRecorder {
		return callOwner(ownerMux, "/security/recovery/owner/assertion/begin", intentBody, nil)
	}
	assertionFinishBody := func(begin *httptest.ResponseRecorder, count uint32) ([]byte, *http.Cookie, string) {
		var result struct {
			IntentID string `json:"intent_id"`
			Options  struct {
				PublicKey struct {
					Challenge string `json:"challenge"`
				} `json:"publicKey"`
			} `json:"options"`
		}
		if e := json.Unmarshal(begin.Body.Bytes(), &result); e != nil {
			t.Fatal(e)
		}
		var assertion []byte
		assertion, e := forgeRuntimeRecoveryAssertion("example.test", "https://example.test", result.Options.PublicKey.Challenge, passkeyID, ownerUID.Bytes[:], signingKey, count)
		if e != nil {
			t.Fatal(e)
		}
		body, e := json.Marshal(map[string]any{"intent_id": result.IntentID, "assertion": json.RawMessage(assertion)})
		if e != nil {
			t.Fatal(e)
		}
		var cookie *http.Cookie
		for _, c := range begin.Result().Cookies() {
			if c.Name == ownerSettingsAssertionCookie {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatal("assertion begin omitted binding cookie")
		}
		return body, cookie, result.IntentID
	}
	staleBegin := beginAssertion()
	if staleBegin.Code != http.StatusOK {
		t.Fatalf("stale test assertion begin: %d %s", staleBegin.Code, staleBegin.Body)
	}
	staleBody, staleCookie, _ := assertionFinishBody(staleBegin, 1)
	staleServer, err := New(enroller, sessions, &fakeClientReg{}, testRegBaseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	staleServer.WithOwnerRecovery(ownerProtocol).WithCallerSource(fakeCallerSessionSource{fakeCallerSource: fakeCallerSource{userID: ownerResult.UserID}, sessionID: "stale-owner-session"})
	staleMux := http.NewServeMux()
	staleServer.Routes(staleMux)
	staleFinish := callOwner(staleMux, "/security/recovery/owner/assertion/finish", staleBody, staleCookie)
	if staleFinish.Code != http.StatusConflict {
		t.Fatalf("stale session confirmation = %d, want 409: %s", staleFinish.Code, staleFinish.Body)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "old-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("stale/ineligible account reported ready before confirm: %v %v", ready, err)
	}
	confirmBegin := beginAssertion()
	if confirmBegin.Code != http.StatusOK {
		t.Fatalf("fresh assertion begin: %d %s", confirmBegin.Code, confirmBegin.Body)
	}
	confirmBody, confirmCookie, _ := assertionFinishBody(confirmBegin, 2)
	confirmed := callOwner(ownerMux, "/security/recovery/owner/assertion/finish", confirmBody, confirmCookie)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("signed owner confirmation: %d %s", confirmed.Code, confirmed.Body)
	}
	if err = worker.RunOnce(ctx); err != nil {
		t.Fatalf("deliver owner-change notices: %v", err)
	}
	if mailCapture.count != 3 || !containsString(mailCapture.recipients, ownerEmail) || !containsString(mailCapture.recipients, backupAddress) {
		t.Fatalf("previous contacts were not both notified: %+v", mailCapture.recipients)
	}
	contacts, err = q.ListActiveRecoveryContacts(ctx, db.ListActiveRecoveryContactsParams{UserID: ownerUID, Region: "EU"})
	if err != nil || len(contacts) != 2 {
		t.Fatalf("confirmed contacts: %+v %v", contacts, err)
	}
	var foundBackup bool
	for _, contact := range contacts {
		if contact.Role == "backup" {
			decoded, e := recoverymail.Decrypt(bytes.Repeat([]byte{3}, 32), "EU", contact.AddressEncrypted)
			if e != nil || decoded.To != backupAddress {
				t.Fatalf("persisted second address mismatch: %+v %v", decoded, e)
			}
			foundBackup = true
		}
	}
	if !foundBackup {
		t.Fatal("second inbox contact was not persisted")
	}
	security, err = q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: ownerUID, Region: "EU"})
	if err != nil || security.RecoveryPolicy != "business_two_email" || !security.BusinessProtected {
		t.Fatalf("owner policy not committed: %+v %v", security, err)
	}
	if current, err := tokens.IsAccountTokenCurrent(ctx, "old-owner-token", ownerResult.UserID, "EU", clientID); err != nil || current {
		t.Fatalf("old token survived settings change: %v %v", current, err)
	}
	newVersion, err := tokens.CurrentSessionVersion(ctx, ownerResult.UserID, "EU")
	if err != nil {
		t.Fatal(err)
	}
	if err = tokens.BindAccessToken(ctx, "new-owner-token", ownerResult.UserID, "EU", clientID, newVersion, time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := tokens.RecordBusinessEligibility(ctx, "new-owner-token", clientID, "EU", true); err != nil || !ok {
		t.Fatalf("record fresh owner eligibility: %v %v", ok, err)
	}
	if current, err := tokens.IsAccountTokenCurrent(ctx, "new-owner-token", ownerResult.UserID, "EU", clientID); err != nil || !current {
		t.Fatalf("fresh token is stale: %v %v", current, err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || !ready {
		t.Fatalf("fresh eligible session business_ready = %v, %v", ready, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE recovery_contacts SET active=false WHERE user_id=$1 AND region='EU' AND role='backup'`, ownerUID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("a single sign-in passkey qualified as a spare: %v %v", ready, err)
	}
	totpID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mfa_factors(id,user_id,region,type,secret) VALUES($1,$2,'EU','totp',decode('01','hex'))`, totpID, ownerUID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("pending authenticator qualified as a backup: %v %v", ready, err)
	}
	security, err = q.GetAccountSecurityState(ctx, db.GetAccountSecurityStateParams{UserID: ownerUID, Region: "EU"})
	if err != nil || security.RecoveryPolicy != "business_two_email" {
		t.Fatalf("adding an authenticator changed the two-email opt-in: %+v %v", security, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE account_security_state SET recovery_authenticator_enabled=true WHERE user_id=$1 AND region='EU'`, ownerUID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mfa_factors SET used=true WHERE id=$1`, totpID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || !ready {
		t.Fatalf("confirmed opted-in authenticator did not qualify as a backup: %v %v", ready, err)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM mfa_factors WHERE id=$1`, totpID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("exhausted backup factors still qualified: %v %v", ready, err)
	}
	savedCodeID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO recovery_codes(id,user_id,code_hash,salt) VALUES($1,$2,decode(repeat('01',32),'hex'),decode(repeat('02',16),'hex'))`, savedCodeID, ownerUID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || !ready {
		t.Fatalf("unused saved recovery code did not qualify: %v %v", ready, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE recovery_codes SET used_at=now() WHERE id=$1`, savedCodeID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("exhausted saved recovery code still qualified: %v %v", ready, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE recovery_contacts SET active=true WHERE user_id=$1 AND region='EU' AND role='backup'`, ownerUID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE account_security_state SET session_version=session_version+1 WHERE user_id=$1 AND region='EU'`, ownerUID); err != nil {
		t.Fatal(err)
	}
	if ready, err := tokens.BusinessRecoveryReady(ctx, "new-owner-token", clientID, "EU"); err != nil || ready {
		t.Fatalf("stale session remained business-ready: %v %v", ready, err)
	}
	replayConfirm := callOwner(ownerMux, "/security/recovery/owner/assertion/finish", confirmBody, confirmCookie)
	if replayConfirm.Code == http.StatusOK {
		t.Fatal("replayed signed confirmation succeeded")
	}
	// Rollback is executable after the application has stopped using identifiers.
	down, err := os.ReadFile("../../db/migrations/0023_account_identifiers.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, string(down)); err != nil {
		t.Fatal("rollback", err)
	}
}
