-- ======================================================================================
-- V6 (part 7, the support assistant).
-- assistant_drafts: payments the assistant PREPARED. A draft moves no money: the user confirms it through
-- POST /api/assistant/drafts/{id}/confirm, which runs the normal transfer (limits, fraud check, step-up).
-- status: PENDING until confirmed, cancelled or expired (expires_at). confirmed_transfer_id links the real transfer.
-- ======================================================================================
CREATE TABLE assistant_drafts (
    id                    UUID         PRIMARY KEY,
    user_id               UUID         NOT NULL REFERENCES users (id),
    to_email              VARCHAR(254) NOT NULL,
    amount_paise          BIGINT       NOT NULL CHECK (amount_paise > 0),
    note                  VARCHAR(140),
    status                VARCHAR(10)  NOT NULL DEFAULT 'PENDING'
                          CHECK (status IN ('PENDING', 'CONFIRMED', 'CANCELLED')),
    created_at            TIMESTAMPTZ  NOT NULL,
    expires_at            TIMESTAMPTZ  NOT NULL,
    confirmed_transfer_id UUID
);

CREATE INDEX idx_assistant_drafts_user ON assistant_drafts (user_id, created_at DESC);
