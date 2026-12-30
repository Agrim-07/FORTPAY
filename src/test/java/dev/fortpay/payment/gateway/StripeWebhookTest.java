package dev.fortpay.payment.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;

import dev.fortpay.payment.GatewayEvent;
import dev.fortpay.support.MutableClock;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.json.JsonMapper;

/** Stripe's timestamped webhook signature and the translation of its JSON into a GatewayEvent. */
class StripeWebhookTest {

    private final MutableClock clock = new MutableClock();
    private final StripeWebhook webhook = new StripeWebhook(
            TestProperties.withGateway(TestProperties.gateway(Provider.STRIPE, "http://unused")), JsonMapper.builder().build(),
            clock);
    /** Signs the way Stripe does, with the same fake secret the webhook was given. */
    private final TimestampedHmac stripeSide = new TimestampedHmac(
            TestProperties.STRIPE_WEBHOOK_SECRET.getBytes(StandardCharsets.UTF_8), Duration.ofMinutes(5), clock);

    static String succeededBody(String eventId, String intentId, long amountReceived, boolean livemode) {
        return """
                {"id":"%s","object":"event","livemode":%s,"type":"payment_intent.succeeded",
                 "data":{"object":{"id":"%s","object":"payment_intent","amount":%d,"amount_received":%d,"currency":"inr"}}}"""
                .formatted(eventId, livemode, intentId, amountReceived, amountReceived);
    }

    private HttpHeaders signed(String body, long timestamp) {
        HttpHeaders headers = new HttpHeaders();
        headers.set(StripeWebhook.SIGNATURE_HEADER, stripeSide.sign(body, timestamp));
        return headers;
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    @Test
    void acceptsAFreshCorrectSignatureOnly() {
        String body = succeededBody("evt_1", "pi_1", 500, false);

        assertThat(webhook.isAuthentic(signed(body, now()), body)).isTrue();
        assertThat(webhook.isAuthentic(signed(body, now() - 301), body)).isFalse();   // older than 5 minutes: replay
        assertThat(webhook.isAuthentic(signed(body, now()), body.replace("pi_1", "pi_2"))).isFalse();
    }

    @Test
    void anyOfSeveralV1SignaturesMayMatchWhileSecretsAreRotated() {
        String body = succeededBody("evt_1", "pi_1", 500, false);
        String good = stripeSide.sign(body, now());                       // t=...,v1=<good>
        HttpHeaders headers = new HttpHeaders();
        headers.set(StripeWebhook.SIGNATURE_HEADER, good.replace(",v1=", ",v1=00ff,v1="));   // t=...,v1=00ff,v1=<good>

        assertThat(webhook.isAuthentic(headers, body)).isTrue();
    }

    @Test
    void translatesASucceededPaymentIntentUsingTheAmountReceived() {
        String body = succeededBody("evt_1", "pi_1", 500, false);

        assertThat(webhook.parse(signed(body, now()), body).orElseThrow()).isEqualTo(
                new GatewayEvent(Provider.STRIPE, "evt_1", GatewayEvent.Type.CAPTURED, "pi_1", 500, "INR"));
    }

    @Test
    void liveModeEventsAreRefusedEvenWhenSigned() {
        String body = succeededBody("evt_1", "pi_1", 500, true);

        assertThat(webhook.parse(signed(body, now()), body)).isEmpty();
    }

    @Test
    void otherEventTypesAreRecognisedButNotActedOn() {
        String body = "{\"id\":\"evt_9\",\"type\":\"charge.refunded\",\"livemode\":false,\"data\":{\"object\":{}}}";

        assertThat(webhook.parse(signed(body, now()), body).orElseThrow().type()).isEqualTo(GatewayEvent.Type.OTHER);
    }
}
