-- Regional, durable state for passkey recovery and account-wide session fencing.
SET lock_timeout = '3s';
SET statement_timeout = '30s';

CREATE TABLE account_security_state (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    recovery_policy text NOT NULL CHECK (recovery_policy IN ('email', 'protected', 'business_two_email')),
    policy_version bigint NOT NULL DEFAULT 1 CHECK (policy_version > 0),
    session_version bigint NOT NULL DEFAULT 1 CHECK (session_version > 0),
    business_protected boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, region)
);

CREATE TABLE recovery_contacts (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    address_hash bytea NOT NULL,
    address_encrypted bytea NOT NULL,
    verified_at timestamptz NOT NULL,
    role text NOT NULL CHECK (role IN ('primary', 'backup')),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, id),
    UNIQUE (user_id, role),
    UNIQUE (region, address_hash)
);
CREATE INDEX idx_recovery_contacts_user_active ON recovery_contacts(user_id, region) WHERE active;

CREATE TABLE recovery_requests (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    browser_cookie_hash bytea NOT NULL,
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    state text NOT NULL CHECK (state IN ('pending', 'verified', 'completed', 'canceled', 'expired')),
    started_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    registration_expires_at timestamptz,
    completed_at timestamptz,
    canceled_at timestamptz,
    CHECK (expires_at > started_at),
    CHECK (registration_expires_at IS NULL OR (verified_at IS NOT NULL AND registration_expires_at <= expires_at)),
    UNIQUE (id, user_id, region)
);
CREATE INDEX idx_recovery_requests_account_active ON recovery_requests(user_id, region, started_at DESC)
    WHERE state IN ('pending', 'verified');
CREATE UNIQUE INDEX idx_recovery_requests_one_verified ON recovery_requests(user_id, region)
    WHERE state = 'verified';
CREATE INDEX idx_recovery_requests_expiry ON recovery_requests(expires_at)
    WHERE state IN ('pending', 'verified');
CREATE INDEX idx_recovery_requests_browser ON recovery_requests(region, browser_cookie_hash, expires_at);

CREATE TABLE recovery_request_contacts (
    request_id uuid NOT NULL,
    user_id uuid NOT NULL,
    region text NOT NULL,
    contact_id uuid NOT NULL,
    alert_accepted_at timestamptz,
    code_verifier bytea,
    code_expires_at timestamptz,
    code_consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (request_id, contact_id),
    FOREIGN KEY (request_id, user_id, region) REFERENCES recovery_requests(id, user_id, region) ON DELETE CASCADE,
    FOREIGN KEY (user_id, contact_id) REFERENCES recovery_contacts(user_id, id) ON DELETE CASCADE,
    CHECK ((code_verifier IS NULL) = (code_expires_at IS NULL))
);
CREATE INDEX idx_recovery_request_contacts_due ON recovery_request_contacts(region, alert_accepted_at)
    WHERE alert_accepted_at IS NOT NULL AND code_consumed_at IS NULL;

CREATE TABLE recovery_totp_steps (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    factor_id uuid NOT NULL REFERENCES mfa_factors(id) ON DELETE CASCADE,
    time_step bigint NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, factor_id, time_step)
);

CREATE TABLE recovery_attempt_budgets (
    region text NOT NULL,
    subject_hash bytea NOT NULL,
    window_started_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (region, subject_hash, window_started_at)
);
CREATE INDEX idx_recovery_attempt_budgets_expiry ON recovery_attempt_budgets(window_started_at);

CREATE TABLE recovery_audit_events (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    request_id uuid,
    event_type text NOT NULL CHECK (event_type IN ('started', 'alert_accepted', 'proof_verified', 'canceled', 'expired', 'completed', 'contact_changed', 'policy_changed')),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (request_id, user_id, region) REFERENCES recovery_requests(id, user_id, region) ON DELETE CASCADE
);
CREATE INDEX idx_recovery_audit_user_time ON recovery_audit_events(user_id, region, occurred_at DESC);

CREATE TABLE recovery_mail_deliveries (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    request_id uuid,
    contact_id uuid,
    message_kind text NOT NULL CHECK (message_kind IN ('alert', 'code', 'cancellation', 'completion')),
    idempotency_key text NOT NULL,
    accepted_at timestamptz,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (request_id, user_id, region) REFERENCES recovery_requests(id, user_id, region) ON DELETE CASCADE,
    FOREIGN KEY (user_id, contact_id) REFERENCES recovery_contacts(user_id, id) ON DELETE CASCADE,
    UNIQUE (region, idempotency_key)
);
CREATE INDEX idx_recovery_mail_due ON recovery_mail_deliveries(region, next_attempt_at) WHERE accepted_at IS NULL;

CREATE TABLE business_recovery_eligibility (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    client_id text NOT NULL REFERENCES relying_parties(client_id),
    token_id text NOT NULL,
    owner_eligible boolean NOT NULL,
    expires_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (region, token_id),
    UNIQUE (user_id, region, client_id, token_id)
);
CREATE INDEX idx_business_recovery_eligibility_expiry ON business_recovery_eligibility(expires_at);

CREATE TABLE account_token_bindings (
    token_id text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    client_id text NOT NULL REFERENCES relying_parties(client_id),
    session_version bigint NOT NULL CHECK (session_version > 0),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (token_id, user_id, region)
);
CREATE INDEX idx_account_token_bindings_user ON account_token_bindings(user_id, region, expires_at);
CREATE INDEX idx_account_token_bindings_expiry ON account_token_bindings(expires_at);

ALTER TABLE sessions ADD COLUMN session_version bigint NOT NULL DEFAULT 1 CHECK (session_version > 0);
CREATE INDEX idx_sessions_user_region_active ON sessions(user_id, region, expires_at) WHERE revoked_at IS NULL;
