-- ======================================================================================
-- V7 (part 8, Module 8: compliance). See docs/compliance/.
-- - saved_cards: a card the customer saved AT THE GATEWAY. FortPay keeps the gateway's token (encrypted, like the
--   TOTP secret) and what the RBI card-on-file rules and PCI DSS let a merchant show: brand, last 4 digits, expiry.
--   Never the card number or the security code. The CHECKs make the database itself refuse anything that looks
--   like more.
-- - users.closed_at: an account the customer closed (DPDP Act: right to erasure). The row stays, because the ledger
--   points at it and money records must be kept (PMLA), but the personal data in it is wiped.
-- - audit_events: still append-only, except that rows older than 400 days may now be deleted (retention). 400 days
--   = PCI DSS 10.5.1's 12 months + a margin; DPDP Rule 8 also asks for one year of logs. The limit is in the
--   database, so a bug or a typo in the retention settings can't delete recent evidence.
-- ======================================================================================
CREATE TABLE saved_cards (
    id          UUID PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users (id),
    provider    VARCHAR(20) NOT NULL,
    token_enc   TEXT        NOT NULL,                            -- AES-GCM (SecretCipher), associated data = card id
    brand       VARCHAR(20) NOT NULL,
    last4       CHAR(4)     NOT NULL CONSTRAINT saved_cards_last4_digits CHECK (last4 ~ '^[0-9]{4}$'),
    exp_month   SMALLINT    NOT NULL CONSTRAINT saved_cards_month CHECK (exp_month BETWEEN 1 AND 12),
    exp_year    SMALLINT    NOT NULL CONSTRAINT saved_cards_year CHECK (exp_year BETWEEN 2000 AND 2100),
    created_at  TIMESTAMPTZ NOT NULL,
    -- the brand is a word like "visa", never digits: a card number pasted into the wrong column is refused
    CONSTRAINT saved_cards_brand_is_a_word CHECK (brand ~ '^[a-z_]{2,20}$')
);
CREATE INDEX idx_saved_cards_user ON saved_cards (user_id);

ALTER TABLE users ADD COLUMN closed_at TIMESTAMPTZ;

-- retention: these tables are cleaned by age (RetentionService); the indexes keep each DELETE cheap
CREATE INDEX idx_audit_at ON audit_events (at);
CREATE INDEX idx_otp_expires ON otp_challenges (expires_at);
CREATE INDEX idx_idempotency_created ON idempotency_keys (created_at);

CREATE FUNCTION audit_retention_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND OLD.at < now() - INTERVAL '400 days' THEN
        RETURN OLD;                                              -- old enough: retention may delete it
    END IF;
    RAISE EXCEPTION 'audit_events is append-only: % is not allowed (DELETE only for rows older than 400 days)', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER audit_append_only ON audit_events;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_retention_only();
