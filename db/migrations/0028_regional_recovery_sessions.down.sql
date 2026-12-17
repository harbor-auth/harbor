SET lock_timeout = '3s';
SET statement_timeout = '30s';

DROP INDEX IF EXISTS idx_sessions_user_region_active;
ALTER TABLE sessions DROP COLUMN IF EXISTS session_version;
DROP TABLE IF EXISTS account_token_bindings;
DROP TABLE IF EXISTS business_recovery_eligibility;
DROP TABLE IF EXISTS recovery_mail_deliveries;
DROP TABLE IF EXISTS recovery_audit_events;
DROP TABLE IF EXISTS recovery_attempt_budgets;
DROP TABLE IF EXISTS recovery_totp_steps;
DROP TABLE IF EXISTS recovery_request_contacts;
DROP TABLE IF EXISTS recovery_requests;
DROP TABLE IF EXISTS recovery_contacts;
DROP TABLE IF EXISTS account_security_state;
