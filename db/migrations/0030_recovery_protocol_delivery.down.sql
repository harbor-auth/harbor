SET lock_timeout = '3s';
SET statement_timeout = '30s';

DROP INDEX IF EXISTS idx_recovery_contact_cancel_token;
ALTER TABLE recovery_requests DROP COLUMN IF EXISTS registration_session_key;
ALTER TABLE recovery_request_contacts
    DROP COLUMN IF EXISTS code_required,
    DROP COLUMN IF EXISTS cancellation_token_hash;
