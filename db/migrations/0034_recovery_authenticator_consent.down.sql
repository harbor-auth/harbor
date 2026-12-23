ALTER TABLE recovery_settings_intents
    DROP COLUMN factor_id;

ALTER TABLE account_security_state
    DROP COLUMN recovery_authenticator_enabled;
