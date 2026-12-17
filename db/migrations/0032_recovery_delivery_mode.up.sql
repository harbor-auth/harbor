ALTER TABLE recovery_requests
    ADD COLUMN delivery_mode text NOT NULL DEFAULT 'delayed_email'
    CHECK (delivery_mode IN ('delayed_email', 'immediate_mixed', 'immediate_local'));
