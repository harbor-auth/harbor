SET lock_timeout = '3s';
SET statement_timeout = '30s';

ALTER TABLE business_recovery_eligibility
    ADD COLUMN operation text NOT NULL DEFAULT 'record' CHECK (operation IN ('record', 'invalidate')),
    ADD COLUMN decision_version bigint CHECK (decision_version IS NULL OR decision_version > 0);

CREATE TABLE business_recovery_decision_heads (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    client_id text NOT NULL REFERENCES relying_parties(client_id),
    decision_version bigint NOT NULL CHECK (decision_version > 0),
    token_id text NOT NULL,
    owner_eligible boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, region, client_id)
);
