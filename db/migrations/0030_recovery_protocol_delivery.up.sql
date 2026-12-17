SET lock_timeout = '3s';
SET statement_timeout = '30s';

ALTER TABLE recovery_request_contacts
    ADD COLUMN cancellation_token_hash bytea,
    ADD COLUMN code_required boolean NOT NULL DEFAULT true;

ALTER TABLE recovery_requests ADD COLUMN registration_session_key text;

CREATE UNIQUE INDEX idx_recovery_contact_cancel_token
    ON recovery_request_contacts(region, cancellation_token_hash)
    WHERE cancellation_token_hash IS NOT NULL;
