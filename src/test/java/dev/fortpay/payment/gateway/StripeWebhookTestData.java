package dev.fortpay.payment.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;

import dev.fortpay.support.TestProperties;

/** Stripe-style webhook bodies and signatures for tests in other packages. */
public final class StripeWebhookTestData {

    private static final TimestampedHmac STRIPE_SIDE = new TimestampedHmac(
            TestProperties.STRIPE_WEBHOOK_SECRET.getBytes(StandardCharsets.UTF_8), Duration.ofMinutes(5), Clock.systemUTC());

    private StripeWebhookTestData() {
    }

    public static String succeededBody(String eventId, String intentId, long amountReceived) {
        return StripeWebhookTest.succeededBody(eventId, intentId, amountReceived, false);
    }

    /** The Stripe-Signature header value for a body, as if Stripe signed it at the given time. */
    public static String sign(String body, long timestampSeconds) {
        return STRIPE_SIDE.sign(body, timestampSeconds);
    }
}
