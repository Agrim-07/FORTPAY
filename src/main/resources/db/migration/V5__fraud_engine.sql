-- ======================================================================================
-- V5 (part 5, fraud engine).
-- - users.totp_enabled_at: when the authenticator app was turned on. Step-up only trusts an authenticator that has
--   been on for a day, so an attacker holding a session can't enrol their own phone and approve their own theft.
--   Existing authenticators count as old (set to their account's creation time).
-- - known_devices: devices that have sent a successful payment for a user (SHA-256 of the app's X-Device-Id only).
-- - an index for the fraud signals: "this sender's transfers in the last hour / day", read before every transfer.
-- ======================================================================================
ALTER TABLE users ADD COLUMN totp_enabled_at TIMESTAMPTZ;
UPDATE users SET totp_enabled_at = created_at WHERE totp_enabled;

CREATE TABLE known_devices (
    user_id      UUID        NOT NULL REFERENCES users (id),
    device_hash  VARCHAR(64) NOT NULL,
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, device_hash)
);

CREATE INDEX idx_entries_sender_kind_time ON journal_entries (initiated_by, kind, created_at DESC);
