-- Queries for the sessions table (opaque, rotating, one-time-use refresh
-- tokens; DESIGN §3.5, §10). The query IS the contract (DESIGN §1.3):
-- `sqlc generate` (via @codegen) produces typed Go — never hand-write DB types.

-- name: GetSession :one
SELECT * FROM sessions
WHERE id = $1;

-- GetActiveSession returns a session ONLY when it is still usable — not revoked,
-- not expired, and whose underlying grant is still active. Auth flows (refresh-
-- token rotation; DESIGN §3.5) MUST use this rather than GetSession, which
-- returns revoked/expired rows for admin/audit purposes.
--
-- The LEFT JOIN on grants handles sessions with NULL grant_id (legacy rows
-- created before grant_id was added). For those rows, grants.revoked_at is NULL
-- so they pass the filter. Sessions with a grant_id only pass if the grant is
-- not revoked.
-- name: GetActiveSession :one
SELECT sessions.* FROM sessions
LEFT JOIN grants ON sessions.grant_id = grants.id
WHERE sessions.id = $1
  AND sessions.revoked_at IS NULL
  AND sessions.expires_at > now()
  AND (sessions.grant_id IS NULL OR grants.revoked_at IS NULL);

-- name: ListSessionsByUser :many
SELECT * FROM sessions
WHERE user_id = $1
  AND revoked_at IS NULL
ORDER BY created_at DESC;

-- name: CreateSession :one
INSERT INTO sessions (
    id, region, user_id, client_id, grant_id, device_label, refresh_token_hash, expires_at, scopes, auth_time, acr, amr, session_version
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
    COALESCE((SELECT session_version FROM account_security_state WHERE user_id=$3 AND region=$2), 1)
)
RETURNING *;

-- name: RevokeSession :exec
UPDATE sessions
SET revoked_at = now()
WHERE id = $1
  AND revoked_at IS NULL;

-- name: RevokeSessionIfActive :execrows
-- Compare-and-swap used by refresh rotation. Exactly one concurrent replica
-- may transition the old token from active to revoked.
UPDATE sessions
SET revoked_at = now()
WHERE id = $1
  AND revoked_at IS NULL
  AND expires_at > now()
  AND (NOT EXISTS (SELECT 1 FROM account_security_state state WHERE state.user_id=sessions.user_id AND state.region=sessions.region)
       OR EXISTS (SELECT 1 FROM account_security_state state WHERE state.user_id=sessions.user_id AND state.region=sessions.region AND state.session_version=sessions.session_version));

-- RevokeSessionsByUser revokes every active session for a user (e.g. "sign out
-- everywhere", or a forced logout on credential change; DESIGN §9).
-- name: RevokeSessionsByUser :exec
UPDATE sessions
SET revoked_at = now()
WHERE user_id = $1
  AND revoked_at IS NULL;

-- RevokeSessionsByUserClient revokes every active session for a (user, client)
-- pairing — the theft-signal family revoke (DESIGN §3.5, §11.7). Scoped to a
-- single RP so a compromised token at one RP does not force re-auth at others.
-- The partial index idx_sessions_user_client (migration 0005) makes this fast.
-- name: RevokeSessionsByUserClient :exec
UPDATE sessions
SET revoked_at = now()
WHERE user_id = $1
  AND client_id = $2
  AND revoked_at IS NULL;

-- RevokeSessionsByGrant revokes every active session for a specific grant —
-- used when a user revokes a connected app (DESIGN §11.3). Scoped to a single
-- grant so revoking one app connection does not affect other grants for the
-- same (user, client) pair. The partial index idx_sessions_grant_id (migration
-- 0006) makes this fast.
-- name: RevokeSessionsByGrant :exec
UPDATE sessions
SET revoked_at = now()
WHERE grant_id = $1
  AND revoked_at IS NULL;

-- DeleteExpiredSessions reaps rows whose refresh token has expired — background
-- cleanup, off the hot path.
-- name: DeleteExpiredSessions :exec
DELETE FROM sessions
WHERE expires_at < now();

-- GetSessionByHash looks up a session by its refresh_token_hash regardless of
-- revocation or expiry status — the caller (oidc.Service.Refresh) distinguishes
-- theft (revoked row found) from expiry from a fully-valid row. The UNIQUE index
-- added in migration 0004 guarantees at most one row per hash value.
-- name: GetSessionByHash :one
SELECT sessions.* FROM sessions
LEFT JOIN account_security_state state
  ON state.user_id=sessions.user_id AND state.region=sessions.region
WHERE sessions.refresh_token_hash = $1
  AND (state.user_id IS NULL OR sessions.session_version = state.session_version);
