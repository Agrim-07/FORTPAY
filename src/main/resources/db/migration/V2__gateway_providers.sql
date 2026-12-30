-- =====================================================================================
-- V2__gateway_providers.sql  (FortPay part 2)
-- FortPay can now talk to real test-mode gateways (Razorpay, Stripe) as well as the fake one from part 1.
-- Every payment intent and every webhook event now records WHICH gateway it belongs to, and the unique keys
-- include the gateway, because two gateways could in theory use the same id text.
-- Flyway runs this once, after V1, on every database (existing part-1 databases are upgraded in place).
-- =====================================================================================

-- Existing rows all came from the fake gateway, so 'FAKE' is the right value for them. The DEFAULT is only there
-- to fill those old rows; it is dropped right after, so new rows must always say which gateway they belong to.
ALTER TABLE payment_intents
    ADD COLUMN provider VARCHAR(20) NOT NULL DEFAULT 'FAKE'
        CONSTRAINT payment_intents_provider_known CHECK (provider IN ('FAKE', 'RAZORPAY', 'STRIPE'));
ALTER TABLE payment_intents ALTER COLUMN provider DROP DEFAULT;

-- An order id is unique per gateway (was: unique overall)
ALTER TABLE payment_intents DROP CONSTRAINT payment_intents_gateway_order_id_key;
ALTER TABLE payment_intents ADD CONSTRAINT payment_intents_provider_order_unique UNIQUE (provider, gateway_order_id);

ALTER TABLE webhook_events
    ADD COLUMN provider VARCHAR(20) NOT NULL DEFAULT 'FAKE'
        CONSTRAINT webhook_events_provider_known CHECK (provider IN ('FAKE', 'RAZORPAY', 'STRIPE'));
ALTER TABLE webhook_events ALTER COLUMN provider DROP DEFAULT;

-- A replayed event is recognised by (gateway, event id) (was: event id alone)
ALTER TABLE webhook_events DROP CONSTRAINT webhook_events_pkey;
ALTER TABLE webhook_events ADD PRIMARY KEY (provider, event_id);
