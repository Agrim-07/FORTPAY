-- ======================================================================================
-- V4 (part 4, Module 5: detect and respond). Gives incident responders the controls the playbooks need.
-- - users.role: who may use the ops API. CUSTOMER (everyone), SUPPORT (read the audit trail), ADMIN (freeze
--   accounts, end sessions, change roles). Every role change is a "privilege change" the SIEM alerts on.
-- - users.frozen_at / frozen_reason: a frozen account can't log in or move money (playbook PB-01 step 2).
-- - refresh_tokens.mfa: whether the session was opened with an authenticator code. The ops API needs it, and it
--   is copied to every rotated token so the access token keeps saying how the user logged in.
-- ======================================================================================
ALTER TABLE users
    ADD COLUMN role          VARCHAR(20)  NOT NULL DEFAULT 'CUSTOMER'
        CONSTRAINT users_role_known CHECK (role IN ('CUSTOMER', 'SUPPORT', 'ADMIN')),
    ADD COLUMN frozen_at     TIMESTAMPTZ,
    ADD COLUMN frozen_reason VARCHAR(200),
    -- a freeze always says why, so the audit trail and the unfreeze decision have something to go on
    ADD CONSTRAINT users_freeze_has_reason CHECK (frozen_at IS NULL OR frozen_reason IS NOT NULL);

ALTER TABLE refresh_tokens
    ADD COLUMN mfa BOOLEAN NOT NULL DEFAULT FALSE;

-- "end every session of this user" (playbook PB-01) finds the user's families through this index
CREATE INDEX idx_refresh_user ON refresh_tokens (user_id) WHERE revoked_at IS NULL;

-- the audit trail is read by event name during investigations ("every REFUND_SENT since 10:00")
CREATE INDEX idx_audit_event_at ON audit_events (event, at DESC);
