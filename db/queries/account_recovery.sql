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
INSERT INTO recovery_requests(id,user_id,region,browser_cookie_hash,policy_version,state,expires_at)
SELECT sqlc.arg(id), u.id, u.region, sqlc.arg(browser_cookie_hash), s.policy_version, 'pending', sqlc.arg(expires_at)
FROM users u JOIN account_security_state s ON s.user_id=u.id AND s.region=u.region
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region) AND u.status='active'
RETURNING *;

-- name: GetRecoveryRequestForBrowser :one
SELECT r.* FROM recovery_requests r JOIN users u ON u.id=r.user_id AND u.region=r.region
WHERE r.id=$1 AND r.region=$2 AND r.browser_cookie_hash=$3 AND r.expires_at>now()
 AND r.state IN ('pending','verified');

-- name: LockRecoveryAccount :one
SELECT s.* FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE s.user_id=$1 AND s.region=$2 FOR UPDATE OF s;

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

-- name: ConsumeRecoveryTOTPTimeStep :execrows
INSERT INTO recovery_totp_steps(user_id,region,factor_id,time_step)
SELECT u.id,u.region,sqlc.arg(factor_id),sqlc.arg(time_step) FROM users u
WHERE u.id=sqlc.arg(user_id) AND u.region=sqlc.arg(region)
ON CONFLICT DO NOTHING;

-- name: BindAccountToken :execrows
INSERT INTO account_token_bindings(token_id,user_id,region,client_id,session_version,expires_at)
SELECT sqlc.arg(token_id),s.user_id,s.region,sqlc.arg(client_id),s.session_version,sqlc.arg(expires_at)
FROM account_security_state s JOIN users u ON u.id=s.user_id AND u.region=s.region
WHERE s.user_id=sqlc.arg(user_id) AND s.region=sqlc.arg(region);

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
ON CONFLICT(region,token_id) DO UPDATE SET owner_eligible=EXCLUDED.owner_eligible
WHERE business_recovery_eligibility.user_id=EXCLUDED.user_id
 AND business_recovery_eligibility.client_id=EXCLUDED.client_id;

-- name: DeleteExpiredRecoveryState :execrows
DELETE FROM recovery_attempt_budgets WHERE window_started_at < now() - sqlc.arg(retention)::interval;
