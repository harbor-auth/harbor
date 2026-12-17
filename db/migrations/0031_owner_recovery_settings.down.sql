DROP TABLE recovery_settings_intents;
DROP TABLE pending_recovery_contacts;
DROP TRIGGER users_erase_owner_recovery ON users;
DROP FUNCTION erase_owner_recovery_settings();
ALTER TABLE recovery_mail_deliveries DROP CONSTRAINT recovery_mail_deliveries_message_kind_check;
ALTER TABLE recovery_mail_deliveries ADD CONSTRAINT recovery_mail_deliveries_message_kind_check
    CHECK (message_kind IN ('alert', 'code', 'cancellation', 'completion'));
