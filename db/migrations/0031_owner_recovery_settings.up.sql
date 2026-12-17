SET lock_timeout = '3s';
SET statement_timeout = '30s';

ALTER TABLE recovery_mail_deliveries DROP CONSTRAINT recovery_mail_deliveries_message_kind_check;
ALTER TABLE recovery_mail_deliveries ADD CONSTRAINT recovery_mail_deliveries_message_kind_check
    CHECK (message_kind IN ('alert', 'code', 'cancellation', 'completion', 'settings_verification'));

CREATE TABLE pending_recovery_contacts (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    address_hash bytea NOT NULL,
    address_encrypted bytea NOT NULL,
    code_verifier bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, region),
    UNIQUE (region, address_hash)
);

CREATE TABLE recovery_settings_intents (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    region text NOT NULL,
    session_id text NOT NULL,
    webauthn_session_hash bytea NOT NULL,
    pending_contact_id uuid,
    change_hash bytea NOT NULL,
    owner_eligible boolean NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_recovery_settings_intents_expiry ON recovery_settings_intents(expires_at) WHERE consumed_at IS NULL;

CREATE FUNCTION erase_owner_recovery_settings() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status = 'erased' AND OLD.status <> 'erased' THEN
        DELETE FROM recovery_settings_intents WHERE user_id = NEW.id;
        DELETE FROM pending_recovery_contacts WHERE user_id = NEW.id;
        DELETE FROM recovery_contacts WHERE user_id = NEW.id;
        DELETE FROM recovery_mail_deliveries WHERE user_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_erase_owner_recovery AFTER UPDATE OF status ON users
FOR EACH ROW EXECUTE FUNCTION erase_owner_recovery_settings();
