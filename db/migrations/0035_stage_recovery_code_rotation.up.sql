ALTER TABLE recovery_settings_intents
    ADD COLUMN staged_codes jsonb NOT NULL DEFAULT '[]'::jsonb;
