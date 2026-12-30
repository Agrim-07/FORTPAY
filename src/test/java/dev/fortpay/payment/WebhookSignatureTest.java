package dev.fortpay.payment;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.MutableClock;
import dev.fortpay.support.TestProperties;

/** The HMAC webhook check: right key + same body + fresh timestamp, or nothing. */
class WebhookSignatureTest {

    private static final String BODY = "{\"id\":\"evt_1\",\"type\":\"payment.captured\"}";
    private final MutableClock clock = new MutableClock();
    private final WebhookSignature signature =
            new WebhookSignature(TestProperties.keys(), TestProperties.withAuthLimit(20), clock);

    private long now() {
        return clock.instant().getEpochSecond();
    }

    @Test
    void acceptsCorrectSignature() {
        assertThat(signature.isValid(signature.sign(BODY, now()), BODY)).isTrue();
    }

    @Test
    void rejectsChangedBody() {
        assertThat(signature.isValid(signature.sign(BODY, now()), BODY.replace("evt_1", "evt_2"))).isFalse();
    }

    @Test
    void rejectsOldTimestampEvenWithCorrectSignature() {
        assertThat(signature.isValid(signature.sign(BODY, now() - 301), BODY)).isFalse();
    }

    @Test
    void rejectsMissingOrMalformedHeader() {
        assertThat(signature.isValid(null, BODY)).isFalse();
        assertThat(signature.isValid("v1=abc", BODY)).isFalse();
        assertThat(signature.isValid("t=notanumber,v1=abc", BODY)).isFalse();
        assertThat(signature.isValid("t=" + now() + ",v1=" + "0".repeat(64), BODY)).isFalse();
    }
}
