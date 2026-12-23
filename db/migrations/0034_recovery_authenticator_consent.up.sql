ALTER TABLE account_security_state
    ADD COLUMN recovery_authenticator_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE recovery_settings_intents
    ADD COLUMN factor_id uuid;
