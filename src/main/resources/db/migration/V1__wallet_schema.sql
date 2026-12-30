-- =====================================================================================
-- V1__wallet_schema.sql
-- The whole FortPay database, created by Flyway the first time the app starts.
-- Fits in: Flyway runs every V<number>__*.sql file once, in order, and records it in
-- flyway_schema_history, so every machine ends up with exactly the same tables.
-- Money is always stored as BIGINT paise (1 rupee = 100 paise), never as a decimal/float.
-- =====================================================================================

-- ---------- People and login ----------

CREATE TABLE users (
    id               UUID PRIMARY KEY,
    email            VARCHAR(254) NOT NULL UNIQUE,      -- always stored lower-case
    display_name     VARCHAR(80)  NOT NULL,
    totp_secret_enc  TEXT,                              -- AES-GCM encrypted, never plain text
    totp_enabled     BOOLEAN      NOT NULL DEFAULT FALSE,
    totp_last_step   BIGINT,                            -- last 30-second step used: blocks code replay
    created_at       TIMESTAMPTZ  NOT NULL
);

-- One row per one-time code we emailed. Only an HMAC of the code is kept.
CREATE TABLE otp_challenges (
    id           UUID PRIMARY KEY,
    email        VARCHAR(254) NOT NULL,
    code_hmac    VARCHAR(64)  NOT NULL,
    attempts     INT          NOT NULL DEFAULT 0,
    expires_at   TIMESTAMPTZ  NOT NULL,
    consumed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ  NOT NULL
);
CREATE INDEX idx_otp_email_created ON otp_challenges (email, created_at DESC);

-- After a correct email code, users with an authenticator app get one of these and must send a TOTP code.
CREATE TABLE mfa_challenges (
    id           UUID PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES users (id),
    token_hash   VARCHAR(64) NOT NULL UNIQUE,
    attempts     INT         NOT NULL DEFAULT 0,
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ
);

-- Long-lived login tokens. Each use swaps the token for a new one in the same "family".
-- If an already-used token comes back, someone copied it, so the whole family is revoked.
CREATE TABLE refresh_tokens (
    id          UUID PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users (id),
    family_id   UUID        NOT NULL,
    token_hash  VARCHAR(64) NOT NULL UNIQUE,            -- SHA-256 of the token, never the token
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_refresh_family ON refresh_tokens (family_id);

-- ---------- The double-entry ledger ----------

CREATE TABLE accounts (
    id             UUID PRIMARY KEY,
    user_id        UUID UNIQUE REFERENCES users (id),   -- NULL for FortPay's own (system) accounts
    kind           VARCHAR(30) NOT NULL CHECK (kind IN ('USER_WALLET', 'GATEWAY_CLEARING')),
    currency       CHAR(3)     NOT NULL DEFAULT 'INR',
    balance_paise  BIGINT      NOT NULL DEFAULT 0,      -- cached SUM(postings); checked by LedgerAuditor
    created_at     TIMESTAMPTZ NOT NULL,
    -- Last line of defence: even buggy Java code can never push a user wallet below zero.
    CONSTRAINT wallet_never_negative CHECK (kind <> 'USER_WALLET' OR balance_paise >= 0),
    CONSTRAINT wallet_has_owner CHECK (kind <> 'USER_WALLET' OR user_id IS NOT NULL)
);

-- The account that stands for "money the test payment gateway owes us". It goes negative on every top-up.
INSERT INTO accounts (id, user_id, kind, currency, balance_paise, created_at)
VALUES ('00000000-0000-0000-0000-000000000001', NULL, 'GATEWAY_CLEARING', 'INR', 0, now());

-- One business event (a top-up, a transfer, a refund).
CREATE TABLE journal_entries (
    id                UUID PRIMARY KEY,
    kind              VARCHAR(20) NOT NULL CHECK (kind IN ('TOPUP', 'TRANSFER', 'REFUND')),
    initiated_by      UUID        REFERENCES users (id),
    related_entry_id  UUID        REFERENCES journal_entries (id),   -- a refund points at its transfer
    amount_paise      BIGINT      NOT NULL CHECK (amount_paise > 0),
    note              VARCHAR(140),
    created_at        TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_entries_related ON journal_entries (related_entry_id);

-- The money lines of an entry. delta > 0 means money INTO the account, delta < 0 means money OUT.
CREATE TABLE postings (
    id           BIGSERIAL PRIMARY KEY,
    entry_id     UUID        NOT NULL REFERENCES journal_entries (id),
    account_id   UUID        NOT NULL REFERENCES accounts (id),
    delta_paise  BIGINT      NOT NULL CHECK (delta_paise <> 0),
    created_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_postings_account ON postings (account_id, id DESC);
CREATE INDEX idx_postings_entry ON postings (entry_id);

-- Rule 1 of double entry, enforced by the database at COMMIT time:
-- the postings of every entry must add up to exactly zero (money moves, it is never created).
CREATE FUNCTION check_entry_balanced() RETURNS trigger AS $$
DECLARE
    total BIGINT;
BEGIN
    SELECT COALESCE(SUM(delta_paise), 0) INTO total FROM postings WHERE entry_id = NEW.entry_id;
    IF total <> 0 THEN
        RAISE EXCEPTION 'journal entry % is unbalanced by % paise', NEW.entry_id, total;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

-- DEFERRABLE INITIALLY DEFERRED = wait until the transaction commits, after both legs are inserted.
CREATE CONSTRAINT TRIGGER postings_must_balance
    AFTER INSERT ON postings
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_entry_balanced();

-- Rule 2: history is append-only. Mistakes are fixed with a new (reversing) entry, never by editing.
CREATE FUNCTION reject_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER postings_append_only BEFORE UPDATE OR DELETE ON postings
    FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER entries_append_only BEFORE UPDATE OR DELETE ON journal_entries
    FOR EACH ROW EXECUTE FUNCTION reject_change();

-- ---------- Payments (test-mode gateway) ----------

CREATE TABLE payment_intents (
    id                UUID PRIMARY KEY,
    user_id           UUID        NOT NULL REFERENCES users (id),
    gateway_order_id  VARCHAR(64) NOT NULL UNIQUE,
    amount_paise      BIGINT      NOT NULL CHECK (amount_paise > 0),
    status            VARCHAR(20) NOT NULL CHECK (status IN ('CREATED', 'CAPTURED', 'FAILED')),
    entry_id          UUID        REFERENCES journal_entries (id),
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

-- Every webhook event id we have processed. The PRIMARY KEY makes a replayed event a no-op.
CREATE TABLE webhook_events (
    event_id     VARCHAR(100) PRIMARY KEY,
    event_type   VARCHAR(50)  NOT NULL,
    received_at  TIMESTAMPTZ  NOT NULL
);

-- ---------- Safe retries ----------

-- A client sends the same Idempotency-Key when it retries; we return the first answer instead of paying twice.
CREATE TABLE idempotency_keys (
    user_id          UUID         NOT NULL REFERENCES users (id),
    idem_key         VARCHAR(100) NOT NULL,
    request_hash     VARCHAR(64)  NOT NULL,
    response_body    TEXT         NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (user_id, idem_key)
);

-- ---------- Audit trail (feeds the SIEM in Module 5) ----------

CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ  NOT NULL,
    user_id     UUID,
    event       VARCHAR(40)  NOT NULL,
    ip          VARCHAR(45),
    detail      VARCHAR(300)
);
CREATE INDEX idx_audit_user_at ON audit_events (user_id, at DESC);

CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_change();
