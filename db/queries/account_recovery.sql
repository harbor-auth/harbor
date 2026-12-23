-- Recovery persistence. Every user lookup is constrained by home region; missing
-- account_security_state bindings intentionally return no row.

-- name: GetAccountSecurityState :one
SELECT s.* FROM account_security_state s
JOIN users u ON u.id = s.user_id AND u.region = s.region
WHERE s.user_id = $1 AND s.region = sqlc.arg(region);

-- name: UpsertAccountSecurityState :one
INSERT INTO account_security_state (user_id, region, recovery_policy, policy_version, session_version, business_protected)
SELECT u.id, u.region, sqlc.arg(recovery_policy), 1, 1, sqlc.arg(business_protected)
FROM users u WHERE u.id = sqlc.arg(user_id) AND u.region = sqlc.arg(region)
ON CONFLICT (user_id) DO UPDATE SET recovery_policy = EXCLUDED.recovery_policy,
 policy_version = account_security_state.policy_version + 1,
 business_protected = EXCLUDED.business_protected, updated_at = now()
RETURNING *;

-- name: AdvanceAccountSessionVersion :one
UPDATE account_security_state s SET session_version = session_version + 1, updated_at = now()
FROM users u WHERE s.user_id = $1 AND s.region = $2 AND u.id = s.user_id AND u.region = s.region
RETURNING s.session_version;

-- name: CreateRecoveryRequest :one
INSERT INTO recovery_requests(id,user_id,region,browser_cookie_hash,policy_version,state,expires_at,delivery_mode)
SELECT sqlc.arg(id), u.id, u.region, sqlc.arg(browser_cookie_hash), s.policy_version, 'pending', sqlc.arg(expires_at), sqlc.arg(delivery_mode)
FROM users u JOIN account_security_state s ON s.user_id=u.id AND s.region=u.region
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active'
RETURNING *;

-- name: GetRecoveryRequestForBrowser :one
SELECT r.* FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=$1 AND r.region=$2 AND r.browser_cookie_hash=$3 AND r.expires_at>now()
 AND r.state IN ('pending','verified');

-- name: GetLatestRecoveryRequestForBrowser :one
SELECT r.state, r.expires_at,
 (SELECT (max(rc.alert_accepted_at) + interval '15 minutes')::timestamptz
    FROM recovery_request_contacts rc
   WHERE rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region) AS wait_until
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.region=sqlc.arg(region) AND r.browser_cookie_hash=sqlc.arg(browser_cookie_hash)
 AND r.expires_at>now() AND r.state IN ('pending','verified')
ORDER BY r.started_at DESC LIMIT 1;

-- name: FindRecoveryRequestForBrowser :one
SELECT r.id, r.user_id FROM recovery_requests r
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.region=sqlc.arg(region) AND r.browser_cookie_hash=sqlc.arg(browser_cookie_hash)
 AND r.expires_at>now() AND r.state IN ('pending','verified')
ORDER BY r.started_at DESC LIMIT 1;

-- name: AddRecoveryRequestContact :execrows
INSERT INTO recovery_request_contacts(request_id,user_id,region,contact_id,code_required)
SELECT r.id,r.user_id,r.region,c.id,sqlc.arg(code_required)
FROM recovery_requests r
JOIN recovery_contacts c ON c.user_id=r.user_id AND c.region=r.region
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=sqlc.arg(request_id) AND r.region=sqlc.arg(region)
 AND c.id=sqlc.arg(contact_id) AND c.active AND c.verified_at IS NOT NULL
 AND r.state='pending' AND r.expires_at>now();

-- name: SetRecoveryCancellationToken :execrows
UPDATE recovery_request_contacts rc SET cancellation_token_hash=sqlc.arg(token_hash)
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE rc.request_id=sqlc.arg(request_id) AND rc.contact_id=sqlc.arg(contact_id)
 AND rc.user_id=r.user_id AND rc.region=r.region AND rc.region=sqlc.arg(region)
 AND r.id=rc.request_id AND r.state='pending' AND r.expires_at>now()
 AND rc.cancellation_token_hash IS NULL;

-- name: FindRecoveryRequestForCancellation :one
SELECT r.id, r.user_id FROM recovery_requests r
JOIN recovery_request_contacts rc ON rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.region=sqlc.arg(region) AND rc.cancellation_token_hash=sqlc.arg(token_hash)
 AND r.expires_at>now() AND r.state IN ('pending','verified');

-- name: LockRecoveryAccount :one
SELECT s.* FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE s.user_id=$1 AND s.region=$2 FOR UPDATE OF s;

-- name: GetRecoveryAuthenticatorRemovalState :one
SELECT s.recovery_policy, s.recovery_authenticator_enabled, s.business_protected,
 EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id=s.user_id AND f.region=s.region AND f.type='totp' AND f.used) AS has_active_factor,
 EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='primary' AND c.active AND c.verified_at IS NOT NULL) AS has_primary,
 EXISTS (SELECT 1 FROM recovery_codes c WHERE c.user_id=s.user_id AND c.used_at IS NULL) AS has_saved_code,
 COALESCE((s.recovery_policy='business_two_email'
  AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='primary' AND c.active AND c.verified_at IS NOT NULL)
  AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='backup' AND c.active AND c.verified_at IS NOT NULL)),false) AS has_two_email,
 (SELECT count(*) FROM credentials c WHERE c.user_id=s.user_id AND c.region=s.region AND c.type='passkey') >= 2 AS has_spare_passkey
FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region);

-- name: MarkRecoveryRequestVerified :execrows
UPDATE recovery_requests r SET state='verified', verified_at=now(),
 registration_expires_at=LEAST(r.expires_at, sqlc.arg(registration_expires_at))
FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE r.id=sqlc.arg(id) AND r.user_id=s.user_id AND r.region=s.region
 AND s.region=sqlc.arg(region) AND r.state='pending' AND r.expires_at>now()
 AND r.policy_version=s.policy_version;

-- name: CancelRecoveryRequest :execrows
UPDATE recovery_requests SET state='canceled', canceled_at=now()
WHERE id=$1 AND region=$2 AND state IN ('pending','verified') AND expires_at>now();

-- name: LockRecoveryRequest :one
SELECT r.* FROM recovery_requests r
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=$1 AND r.region=$2 FOR UPDATE OF r;

-- name: ListRecoveryRequestContacts :many
SELECT rc.*, c.address_encrypted, c.address_hash, c.role
FROM recovery_request_contacts rc
JOIN recovery_contacts c ON c.id=rc.contact_id AND c.user_id=rc.user_id AND c.region=rc.region
JOIN recovery_requests r ON r.id=rc.request_id AND r.user_id=rc.user_id AND r.region=rc.region
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE rc.request_id=$1 AND rc.region=$2 AND c.active AND c.verified_at IS NOT NULL
ORDER BY c.role;

-- name: QueueRecoveryMail :execrows
INSERT INTO recovery_mail_deliveries(id,user_id,region,request_id,contact_id,message_kind,idempotency_key)
SELECT sqlc.arg(id), r.user_id, r.region, r.id, sqlc.arg(contact_id), sqlc.arg(message_kind), sqlc.arg(idempotency_key)
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=sqlc.arg(request_id) AND r.region=sqlc.arg(region) AND r.state IN ('pending','verified')
 AND r.expires_at>now()
ON CONFLICT(region,idempotency_key) DO NOTHING;

-- Claim is safe across worker replicas. The worker must acknowledge only after
-- the mail provider accepts the message; failures release it with backoff.
-- name: ClaimRecoveryMail :many
WITH due AS (
 SELECT d.id FROM recovery_mail_deliveries d
 JOIN users u ON u.id=d.user_id AND u.region=d.region
 LEFT JOIN recovery_requests r ON r.id=d.request_id AND r.user_id=d.user_id AND r.region=d.region
 WHERE d.region=sqlc.arg(region) AND d.accepted_at IS NULL AND d.next_attempt_at<=now()
  AND (d.request_id IS NULL OR (r.state IN ('pending','verified') AND r.expires_at>now()))
 ORDER BY d.next_attempt_at,d.created_at FOR UPDATE OF d SKIP LOCKED
 LIMIT sqlc.arg(batch_size)
)
UPDATE recovery_mail_deliveries d SET attempts=d.attempts+1,
 next_attempt_at=now()+make_interval(secs=>LEAST(3600, power(2,LEAST(d.attempts,10))::integer))
FROM due WHERE d.id=due.id RETURNING d.*;

-- name: SetRecoveryMailPayload :execrows
UPDATE recovery_mail_deliveries d SET payload_encrypted=sqlc.arg(payload_encrypted)
FROM users u WHERE d.id=sqlc.arg(id) AND d.region=sqlc.arg(region) AND d.user_id=u.id AND d.region=u.region
 AND d.accepted_at IS NULL AND (d.request_id IS NULL OR EXISTS (
  SELECT 1 FROM recovery_requests r WHERE r.id=d.request_id AND r.user_id=d.user_id AND r.region=d.region
   AND r.state IN ('pending','verified') AND r.expires_at>now()
 ));

-- name: MarkRecoveryMailAccepted :one
WITH accepted AS (
 UPDATE recovery_mail_deliveries d SET accepted_at=now()
 FROM users u WHERE d.id=sqlc.arg(id) AND d.region=sqlc.arg(region) AND d.user_id=u.id AND d.region=u.region
  AND d.accepted_at IS NULL
 RETURNING d.id,d.region,d.request_id,d.contact_id,d.message_kind
), alert_accepted AS (
 UPDATE recovery_request_contacts rc SET alert_accepted_at=now()
 FROM accepted a JOIN recovery_requests r ON r.id=a.request_id AND r.region=a.region
 WHERE a.message_kind='alert' AND rc.request_id=a.request_id AND rc.contact_id=a.contact_id
  AND rc.user_id=r.user_id AND rc.region=r.region AND rc.alert_accepted_at IS NULL
 RETURNING rc.request_id
)
SELECT count(*)::bigint FROM accepted;

-- name: MarkRecoveryAlertAccepted :execrows
UPDATE recovery_request_contacts rc SET alert_accepted_at=now()
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE rc.request_id=sqlc.arg(request_id) AND rc.contact_id=sqlc.arg(contact_id)
 AND rc.user_id=r.user_id AND rc.region=r.region AND rc.region=sqlc.arg(region)
 AND r.state='pending' AND r.expires_at>now() AND rc.alert_accepted_at IS NULL;

-- Delayed requests release every required email code after all required
-- alerts have been accepted and the hold has elapsed. Immediate mixed requests
-- release only the selected email proof as soon as its alert is accepted.
-- name: QueueDueRecoveryCodes :many
SELECT r.id AS request_id, rc.contact_id, rc.user_id, rc.region
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
JOIN account_security_state s ON s.user_id=r.user_id AND s.region=r.region
JOIN recovery_request_contacts rc ON rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region
WHERE r.region=sqlc.arg(region) AND r.state='pending' AND r.expires_at>now()
 AND r.policy_version=(SELECT s.policy_version FROM account_security_state s WHERE s.user_id=r.user_id AND s.region=r.region)
 AND NOT EXISTS (SELECT 1 FROM recovery_request_contacts x WHERE x.request_id=r.id AND x.user_id=r.user_id AND x.region=r.region AND x.code_required AND x.alert_accepted_at IS NULL)
 AND ((r.delivery_mode='delayed_email' AND
       (SELECT max(x.alert_accepted_at) FROM recovery_request_contacts x WHERE x.request_id=r.id AND x.user_id=r.user_id AND x.region=r.region AND x.code_required) <= now()-interval '15 minutes')
      OR r.delivery_mode IN ('immediate_mixed', 'immediate_local'))
 AND rc.code_required AND rc.code_verifier IS NULL;

-- name: GetRecoveryRequestForCodeMail :one
SELECT r.* FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=sqlc.arg(id) AND r.region=sqlc.arg(region) AND r.state='pending' AND r.expires_at>now()
 AND r.policy_version=(SELECT s.policy_version FROM account_security_state s WHERE s.user_id=r.user_id AND s.region=r.region);

-- name: GetAcceptedRecoveryAlertPayload :one
SELECT d.payload_encrypted FROM recovery_mail_deliveries d
JOIN recovery_requests r ON r.id=d.request_id AND r.user_id=d.user_id AND r.region=d.region
JOIN recovery_request_contacts rc ON rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region AND rc.contact_id=d.contact_id
JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE d.request_id=sqlc.arg(request_id) AND d.contact_id=sqlc.arg(contact_id) AND d.region=sqlc.arg(region)
 AND d.message_kind='alert' AND d.accepted_at IS NOT NULL AND r.state='pending' AND r.expires_at>now()
ORDER BY d.accepted_at DESC LIMIT 1;

-- name: StoreRecoveryEmailCodeVerifier :execrows
UPDATE recovery_request_contacts rc SET code_verifier=$4, code_expires_at=LEAST(now()+interval '10 minutes',r.expires_at)
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE rc.request_id=$1 AND rc.contact_id=$2 AND rc.region=$3 AND rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region
 AND r.state='pending' AND r.expires_at>now() AND rc.alert_accepted_at IS NOT NULL AND rc.code_verifier IS NULL;

-- name: ConsumeRecoveryEmailCode :execrows
UPDATE recovery_request_contacts rc SET code_consumed_at=now()
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE rc.request_id=$1 AND rc.contact_id=$2 AND rc.region=$3 AND rc.request_id=r.id AND rc.user_id=r.user_id AND rc.region=r.region
 AND r.state='pending' AND r.expires_at>now() AND rc.code_expires_at>now() AND rc.code_consumed_at IS NULL AND rc.code_verifier=$4;

-- name: RecordRecoveryAuditEvent :exec
INSERT INTO recovery_audit_events(id,user_id,region,request_id,event_type)
SELECT sqlc.arg(id),r.user_id,r.region,r.id,sqlc.arg(event_type)
FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=sqlc.arg(request_id) AND r.region=sqlc.arg(region);

-- name: CreateRecoveryContact :one
INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role)
SELECT sqlc.arg(id),u.id,u.region,sqlc.arg(address_hash),sqlc.arg(address_encrypted),sqlc.arg(verified_at),sqlc.arg(role)
FROM users u WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) RETURNING *;

-- name: ListActiveRecoveryContacts :many
SELECT c.* FROM recovery_contacts c JOIN users u ON u.id=c.user_id AND u.region=c.region
WHERE c.user_id=$1 AND c.region=$2 AND c.active AND c.verified_at IS NOT NULL ORDER BY c.role;

-- name: UpsertRecoveryAttemptBudget :one
INSERT INTO recovery_attempt_budgets(region,subject_hash,window_started_at,attempts)
VALUES($1,$2,$3,1) ON CONFLICT(region,subject_hash,window_started_at)
DO UPDATE SET attempts=recovery_attempt_budgets.attempts+1,updated_at=now()
RETURNING *;

-- name: TryConsumeRecoveryAttemptBudget :one
INSERT INTO recovery_attempt_budgets(region,subject_hash,window_started_at,attempts)
VALUES(sqlc.arg(region),sqlc.arg(subject_hash),sqlc.arg(window_started_at),1)
ON CONFLICT(region,subject_hash,window_started_at) DO UPDATE
 SET attempts=recovery_attempt_budgets.attempts+1,updated_at=now()
 WHERE recovery_attempt_budgets.attempts < sqlc.arg(max_attempts)
RETURNING attempts;

-- name: ConsumeRecoveryTOTPTimeStep :execrows
INSERT INTO recovery_totp_steps(user_id,region,factor_id,time_step)
SELECT u.id,u.region,f.id,sqlc.arg(time_step)
FROM users u JOIN mfa_factors f ON f.user_id=u.id AND f.region=u.region
JOIN account_security_state s ON s.user_id=u.id AND s.region=u.region
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region)
 AND f.id=sqlc.arg(factor_id) AND f.type='totp' AND f.used AND s.recovery_authenticator_enabled
ON CONFLICT DO NOTHING;

-- name: BindAccountToken :execrows
INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at)
SELECT sqlc.arg(token_id),s.user_id,s.region,sqlc.arg(client_id),s.session_version,sqlc.arg(expires_at)
FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region)
 AND s.session_version=sqlc.arg(session_version) AND u.status='active';

-- name: GetCurrentAccountTokenBinding :one
SELECT b.*,s.recovery_policy,s.business_protected
FROM account_token_bindings b
JOIN account_security_state s ON s.user_id=b.user_id AND s.region=b.region
JOIN users u ON u.id=s.user_id AND u.region=s.region AND u.status='active'
WHERE b.token_id=$1 AND b.client_id=$2 AND b.region=$3 AND b.expires_at>now()
 AND b.session_version=s.session_version;

-- name: RecordBusinessRecoveryEligibility :execrows
INSERT INTO business_recovery_eligibility(user_id,region,client_id,token_id,owner_eligible,expires_at)
SELECT b.user_id,b.region,b.client_id,b.token_id,sqlc.arg(owner_eligible),b.expires_at
FROM account_token_bindings b JOIN account_security_state s ON s.user_id=b.user_id AND s.region=b.region
WHERE b.token_id=sqlc.arg(token_id) AND b.client_id=sqlc.arg(client_id) AND b.region=sqlc.arg(region)
 AND b.expires_at>now() AND b.session_version=s.session_version
ON CONFLICT(region,token_id) DO NOTHING;

-- name: RecordVersionedBusinessRecoveryDecision :one
WITH binding AS MATERIALIZED (
 SELECT b.user_id,b.region,b.client_id,b.token_id,b.expires_at
 FROM account_token_bindings b JOIN account_security_state s ON s.user_id=b.user_id AND s.region=b.region
 JOIN users u ON u.id=b.user_id AND u.region=b.region AND u.status='active'
 WHERE b.token_id=sqlc.arg(token_id) AND b.client_id=sqlc.arg(client_id) AND b.region=sqlc.arg(region)
  AND b.expires_at>now() AND b.session_version=s.session_version
 FOR UPDATE OF s
), decision AS (
 INSERT INTO business_recovery_eligibility(user_id,region,client_id,token_id,owner_eligible,expires_at,operation,decision_version)
 SELECT b.user_id,b.region,b.client_id,b.token_id,sqlc.arg(owner_eligible),b.expires_at,'record',sqlc.arg(decision_version)
 FROM binding b
 WHERE sqlc.arg(operation)::text='record'
  AND NOT EXISTS (SELECT 1 FROM business_recovery_decision_heads h
   WHERE h.user_id=b.user_id AND h.region=b.region AND h.client_id=b.client_id
    AND h.decision_version>=sqlc.arg(decision_version))
 ON CONFLICT(region,token_id) DO NOTHING
 RETURNING user_id,region,client_id,token_id,owner_eligible,operation,decision_version
), known AS (
 SELECT d.user_id,d.region,d.client_id,d.token_id,d.owner_eligible,d.operation,d.decision_version
 FROM decision d
 UNION ALL
 SELECT e.user_id,e.region,e.client_id,e.token_id,e.owner_eligible,e.operation,e.decision_version
 FROM business_recovery_eligibility e JOIN binding b USING(user_id,region,client_id,token_id)
 WHERE e.operation=sqlc.arg(operation) AND e.owner_eligible=sqlc.arg(owner_eligible)
  AND e.decision_version=sqlc.arg(decision_version)
  AND NOT EXISTS (SELECT 1 FROM decision)
 UNION ALL
 -- Withdrawal is represented only by the ordered head. Reuse the token-bound
 -- immutable approval as authority, but never overwrite or replace that row.
 SELECT e.user_id,e.region,e.client_id,e.token_id,false,'invalidate',sqlc.arg(decision_version)::bigint
 FROM business_recovery_eligibility e JOIN binding b USING(user_id,region,client_id,token_id)
 WHERE sqlc.arg(operation)::text='invalidate' AND NOT sqlc.arg(owner_eligible)::boolean
  AND e.operation='record' AND e.owner_eligible AND e.decision_version IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM business_recovery_decision_heads h
   WHERE h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
    AND h.decision_version>sqlc.arg(decision_version))
), accepted AS (
 INSERT INTO business_recovery_decision_heads(user_id,region,client_id,decision_version,token_id,owner_eligible)
 SELECT user_id,region,client_id,decision_version,token_id,owner_eligible FROM known
 ON CONFLICT(user_id,region,client_id) DO UPDATE SET decision_version=EXCLUDED.decision_version,
  token_id=EXCLUDED.token_id,owner_eligible=EXCLUDED.owner_eligible,updated_at=now()
 WHERE business_recovery_decision_heads.decision_version < EXCLUDED.decision_version
 RETURNING decision_version
)
SELECT EXISTS(SELECT 1 FROM accepted) OR EXISTS (
 SELECT 1 FROM known k JOIN business_recovery_decision_heads h USING(user_id,region,client_id)
 WHERE h.decision_version=k.decision_version AND h.token_id=k.token_id
  AND h.owner_eligible=k.owner_eligible
) AS accepted;

-- name: CreatePendingRecoveryContact :one
INSERT INTO pending_recovery_contacts(id,user_id,region,address_hash,address_encrypted,code_verifier,expires_at)
SELECT sqlc.arg(id),u.id,u.region,sqlc.arg(address_hash),sqlc.arg(address_encrypted),sqlc.arg(code_verifier),sqlc.arg(expires_at)
FROM users u JOIN account_security_state s ON s.user_id=u.id AND s.region=u.region
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active'
 AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=u.id AND c.region=u.region AND c.role='primary' AND c.active AND c.verified_at IS NOT NULL)
ON CONFLICT(user_id,region) DO UPDATE SET id=EXCLUDED.id,address_hash=EXCLUDED.address_hash,address_encrypted=EXCLUDED.address_encrypted,
 code_verifier=EXCLUDED.code_verifier,expires_at=EXCLUDED.expires_at,verified_at=NULL,attempts=0,created_at=now()
RETURNING *;

-- name: GetPendingRecoveryContact :one
SELECT p.* FROM pending_recovery_contacts p JOIN users u ON u.id=p.user_id AND u.region=p.region
WHERE p.id=sqlc.arg(id) AND p.user_id=sqlc.arg(user_id) AND p.region=sqlc.arg(region) AND p.expires_at>now() AND p.attempts<5;

-- name: VerifyPendingRecoveryContact :execrows
UPDATE pending_recovery_contacts p SET verified_at=now()
FROM users u WHERE p.id=sqlc.arg(id) AND p.user_id=sqlc.arg(user_id) AND p.region=sqlc.arg(region)
 AND p.expires_at>now() AND p.attempts<5 AND p.verified_at IS NULL AND p.code_verifier=sqlc.arg(code_verifier)
 AND u.id=p.user_id AND u.region=p.region;

-- name: ActivatePendingRecoveryContact :execrows
INSERT INTO recovery_contacts(id,user_id,region,address_hash,address_encrypted,verified_at,role)
SELECT sqlc.arg(contact_id),p.user_id,p.region,p.address_hash,p.address_encrypted,now(),'backup'
FROM pending_recovery_contacts p JOIN users u ON u.id=p.user_id AND u.region=p.region
WHERE p.id=sqlc.arg(id) AND p.user_id=sqlc.arg(user_id) AND p.region=sqlc.arg(region)
 AND p.expires_at>now() AND p.verified_at IS NOT NULL AND p.attempts<5;

-- name: DeletePendingRecoveryContact :execrows
DELETE FROM pending_recovery_contacts p USING users u
WHERE p.id=sqlc.arg(id) AND p.user_id=sqlc.arg(user_id) AND p.region=sqlc.arg(region)
 AND p.expires_at>now() AND p.verified_at IS NOT NULL AND u.id=p.user_id AND u.region=p.region;

-- name: IncrementPendingRecoveryContactAttempt :execrows
UPDATE pending_recovery_contacts p SET attempts=attempts+1
FROM users u WHERE p.id=sqlc.arg(id) AND p.user_id=sqlc.arg(user_id) AND p.region=sqlc.arg(region)
 AND p.expires_at>now() AND p.attempts<5 AND u.id=p.user_id AND u.region=p.region;

-- name: CreateRecoverySettingsIntent :exec
INSERT INTO recovery_settings_intents(id,user_id,region,session_id,webauthn_session_hash,pending_contact_id,factor_id,change_hash,owner_eligible,expires_at)
SELECT sqlc.arg(id),u.id,u.region,sqlc.arg(session_id),sqlc.arg(webauthn_session_hash),sqlc.narg(pending_contact_id),sqlc.narg(factor_id),sqlc.arg(change_hash),sqlc.arg(owner_eligible),sqlc.arg(expires_at)
FROM users u WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active';

-- name: LockRecoverySettingsIntent :one
SELECT i.* FROM recovery_settings_intents i JOIN users u ON u.id=i.user_id AND u.region=i.region
WHERE i.id=sqlc.arg(id) AND i.user_id=sqlc.arg(user_id) AND i.region=sqlc.arg(region)
 AND i.session_id=sqlc.arg(session_id) AND i.expires_at>now() AND i.consumed_at IS NULL FOR UPDATE OF i;

-- name: ConsumeRecoverySettingsIntent :execrows
UPDATE recovery_settings_intents SET consumed_at=now()
WHERE id=sqlc.arg(id) AND user_id=sqlc.arg(user_id) AND region=sqlc.arg(region)
 AND session_id=sqlc.arg(session_id) AND expires_at>now() AND consumed_at IS NULL;

-- name: EnableBusinessTwoEmailRecovery :execrows
UPDATE account_security_state s SET recovery_policy='business_two_email',business_protected=true,
 policy_version=policy_version+1,session_version=session_version+1,updated_at=now()
FROM users u, recovery_settings_intents i
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region) AND u.id=s.user_id AND u.region=s.region
 AND i.id=sqlc.arg(intent_id) AND i.user_id=s.user_id AND i.region=s.region AND i.session_id=sqlc.arg(session_id)
 AND i.expires_at>now() AND i.consumed_at IS NULL AND i.owner_eligible
 AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='backup' AND c.active AND c.address_hash=i.change_hash)
 AND s.recovery_policy<>'business_two_email'
 AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='primary' AND c.active AND c.verified_at IS NOT NULL)
 AND EXISTS (SELECT 1 FROM recovery_contacts c WHERE c.user_id=s.user_id AND c.region=s.region AND c.role='backup' AND c.active AND c.verified_at IS NOT NULL)
 AND EXISTS (SELECT 1 FROM business_recovery_eligibility e JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
  LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
  WHERE e.user_id=s.user_id AND e.region=s.region AND b.expires_at>now() AND b.session_version=s.session_version
   AND e.expires_at>now() AND e.operation='record' AND e.owner_eligible
   AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND h.owner_eligible AND h.decision_version=e.decision_version)));

-- Enabling an already-confirmed factor is a recovery policy change. Keep the
-- business delayed two-email policy intact while making mixed proof paths
-- immediately available. Personal accounts move from email-only to protected.
-- The account lock is held by the caller and the passkey intent is consumed in
-- the same transaction.
-- name: EnableRecoveryAuthenticator :execrows
UPDATE account_security_state s SET
 recovery_policy=CASE WHEN s.business_protected THEN s.recovery_policy ELSE 'protected' END,
 recovery_authenticator_enabled=true,
 business_protected=s.business_protected OR EXISTS (
  SELECT 1 FROM business_recovery_eligibility e JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
  LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
  WHERE e.user_id=s.user_id AND e.region=s.region AND e.operation='record' AND NOT e.owner_eligible
   AND e.expires_at>now() AND b.expires_at>now() AND b.session_version=s.session_version
   AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND NOT h.owner_eligible AND h.decision_version=e.decision_version))
   AND ((SELECT count(*) FROM credentials c WHERE c.user_id=s.user_id AND c.region=s.region AND c.type='passkey')>=2
    OR EXISTS (SELECT 1 FROM recovery_codes c WHERE c.user_id=s.user_id AND c.used_at IS NULL))
 ),
 policy_version=s.policy_version+1,session_version=s.session_version+1,updated_at=now()
FROM users u,recovery_settings_intents i
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region) AND u.id=s.user_id AND u.region=s.region
 AND i.id=sqlc.arg(intent_id) AND i.user_id=s.user_id AND i.region=s.region
 AND i.session_id=sqlc.arg(session_id) AND i.expires_at>now() AND i.consumed_at IS NULL AND NOT i.owner_eligible
 AND i.factor_id=sqlc.arg(factor_id)
 AND EXISTS (SELECT 1 FROM mfa_factors f WHERE f.id=sqlc.arg(factor_id) AND f.user_id=s.user_id AND f.region=s.region AND f.type='totp' AND f.used);

-- name: CancelPendingRecoveryForSettings :execrows
UPDATE recovery_requests SET state='canceled',canceled_at=now()
WHERE user_id=sqlc.arg(user_id) AND region=sqlc.arg(region) AND state IN ('pending','verified');

-- name: DisableRecoveryAuthenticatorAfterMFARemoval :execrows
UPDATE account_security_state s
SET recovery_authenticator_enabled=false,
    policy_version=policy_version+1,
    session_version=session_version+1,
    updated_at=now()
FROM users u
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region)
  AND u.id=s.user_id AND u.region=s.region
  AND s.recovery_authenticator_enabled;

-- name: AdvanceRecoveryCodesVersion :execrows
UPDATE account_security_state
SET policy_version=policy_version+1,session_version=session_version+1,updated_at=now()
WHERE user_id=sqlc.arg(user_id) AND region=sqlc.arg(region);

-- name: InsertRecoverySettingsMail :execrows
INSERT INTO recovery_mail_deliveries(id,user_id,region,message_kind,idempotency_key,payload_encrypted)
SELECT sqlc.arg(id),u.id,u.region,'settings_verification',sqlc.arg(idempotency_key),sqlc.arg(payload_encrypted)
FROM users u WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active';

-- name: DeleteExpiredRecoveryState :execrows
DELETE FROM recovery_attempt_budgets WHERE window_started_at < now() - sqlc.arg(retention)::interval;

-- name: GetAccountSessionVersion :one
SELECT COALESCE((SELECT s.session_version FROM account_security_state s
                 WHERE s.user_id=u.id AND s.region=u.region), 1)::bigint
FROM users u
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active';

-- name: GetBrowserAccountSessionVersion :one
-- A passkey login binds the session to a version only if that passkey still
-- belongs to the account in the same database snapshot.
SELECT COALESCE(s.session_version, 1)::bigint
FROM users u LEFT JOIN account_security_state s ON s.user_id=u.id AND s.region=u.region
WHERE u.id=sqlc.arg(user_id) AND u.status='active'
 AND (sqlc.narg(credential_id)::bytea IS NULL OR EXISTS (
 SELECT 1 FROM credentials c WHERE c.user_id=u.id AND c.region=u.region
 AND c.type='passkey' AND c.webauthn_cred_id=sqlc.narg(credential_id)::bytea
 ));

-- name: GetBusinessRecoveryReady :one
SELECT EXISTS (
 SELECT 1 FROM business_recovery_eligibility e
 JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
 LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
 JOIN account_security_state s ON s.user_id=b.user_id AND s.region=b.region
 JOIN users u ON u.id=s.user_id AND u.region=s.region AND u.status='active'
 WHERE e.token_id=sqlc.arg(token_id) AND e.client_id=sqlc.arg(client_id) AND e.region=sqlc.arg(region)
  AND e.operation='record' AND e.expires_at>now() AND b.expires_at>now()
  AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND h.decision_version=e.decision_version AND h.owner_eligible=e.owner_eligible))
  AND b.session_version=s.session_version AND s.business_protected
  AND (
   (s.recovery_policy='business_two_email' AND EXISTS (SELECT 1 FROM recovery_contacts p WHERE p.user_id=s.user_id AND p.region=s.region AND p.role='primary' AND p.active AND p.verified_at IS NOT NULL) AND EXISTS (SELECT 1 FROM recovery_contacts b WHERE b.user_id=s.user_id AND b.region=s.region AND b.role='backup' AND b.active AND b.verified_at IS NOT NULL))
   OR (SELECT count(*) FROM credentials c WHERE c.user_id=s.user_id AND c.region=s.region AND c.type='passkey')>=2
   OR EXISTS (SELECT 1 FROM recovery_codes c WHERE c.user_id=s.user_id AND c.used_at IS NULL)
   OR (s.recovery_authenticator_enabled AND EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id=s.user_id AND f.region=s.region AND f.type='totp' AND f.used))
  )
);

-- name: IsExpiredBusinessRecoveryApproval :one
-- A stale approval may be acknowledged as terminal during deny-only cleanup.
-- Unknown tokens and live bindings deliberately return false.
SELECT EXISTS (
 SELECT 1 FROM business_recovery_eligibility e
 JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
 LEFT JOIN account_security_state s ON s.user_id=b.user_id AND s.region=b.region
 WHERE e.token_id=sqlc.arg(token_id) AND e.client_id=sqlc.arg(client_id) AND e.region=sqlc.arg(region)
  AND e.operation='record' AND e.owner_eligible
  AND (e.expires_at<=now() OR b.expires_at<=now() OR s.user_id IS NULL OR b.session_version<>s.session_version)
);

-- name: EnsureAccountSecurityState :exec
INSERT INTO account_security_state (user_id, region, recovery_policy, policy_version, session_version, business_protected)
SELECT u.id, u.region, 'email', 1, 1, false FROM users u
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region)
ON CONFLICT(user_id) DO NOTHING;

-- name: StageRecoverySettingsCodes :execrows
UPDATE recovery_settings_intents
SET staged_codes = sqlc.arg(staged_codes)::jsonb
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND region = sqlc.arg(region)
  AND session_id = sqlc.arg(session_id) AND consumed_at IS NULL AND expires_at > now();

-- name: GetStagedRecoverySettingsCodes :one
SELECT staged_codes, change_hash FROM recovery_settings_intents
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND region = sqlc.arg(region)
  AND session_id = sqlc.arg(session_id) AND consumed_at IS NOT NULL AND expires_at > now();

-- name: ClearStagedRecoverySettingsCodes :execrows
UPDATE recovery_settings_intents SET staged_codes = '[]'::jsonb
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND region = sqlc.arg(region)
  AND session_id = sqlc.arg(session_id) AND consumed_at IS NOT NULL AND expires_at > now();

-- Confirmed saved codes can satisfy a current non-owner Cloud protection
-- decision. This deliberately does not enable owner two-email recovery.
-- name: EnableBusinessProtectionFromRecoveryCodes :execrows
UPDATE account_security_state s SET recovery_policy='protected', business_protected=true
FROM recovery_settings_intents i
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region)
 AND i.id=sqlc.arg(intent_id) AND i.user_id=s.user_id AND i.region=s.region
 AND i.session_id=sqlc.arg(session_id) AND i.expires_at>now() AND i.consumed_at IS NOT NULL
 AND EXISTS (SELECT 1 FROM recovery_codes c WHERE c.user_id=s.user_id AND c.used_at IS NULL)
 AND EXISTS (
  SELECT 1 FROM business_recovery_eligibility e
  JOIN account_token_bindings b ON b.token_id=e.token_id AND b.user_id=e.user_id AND b.region=e.region AND b.client_id=e.client_id
  LEFT JOIN business_recovery_decision_heads h ON h.user_id=e.user_id AND h.region=e.region AND h.client_id=e.client_id
  WHERE e.user_id=s.user_id AND e.region=s.region AND e.operation='record' AND NOT e.owner_eligible
   AND e.expires_at>now() AND b.expires_at>now() AND b.session_version=s.session_version
   AND ((h.user_id IS NULL AND e.decision_version IS NULL) OR (h.token_id=e.token_id AND NOT h.owner_eligible AND h.decision_version=e.decision_version))
 );
