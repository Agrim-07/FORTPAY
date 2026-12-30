package dev.fortpay.payment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.UncheckedIOException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import dev.fortpay.payment.gateway.StripeWebhookTestData;
import dev.fortpay.support.IntegrationTest;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.JsonNode;

/**
 * The "add money" story with Stripe selected: a PaymentIntent is opened (local stub plays Stripe's API), then a
 * Stripe-signed payment_intent.succeeded webhook credits the wallet. Underpaid and stale webhooks are refused.
 */
class StripeTopUpFlowTest extends IntegrationTest {

    private static final long AMOUNT = 40_000;
    private static final StubHttpServer STRIPE = startStub();

    private static StubHttpServer startStub() {
        try {
            return new StubHttpServer();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @DynamicPropertySource
    static void useStripe(DynamicPropertyRegistry registry) {
        registry.add("fortpay.gateway.provider", () -> "stripe");
        registry.add("fortpay.gateway.stripe.base-url", STRIPE::baseUrl);
        registry.add("fortpay.gateway.stripe.secret-key", () -> TestProperties.STRIPE_SECRET_KEY);
        registry.add("fortpay.gateway.stripe.webhook-secret", () -> TestProperties.STRIPE_WEBHOOK_SECRET);
    }

    @AfterAll
    static void stopStub() {
        STRIPE.close();
    }

    @BeforeEach
    void resetStub() {
        STRIPE.reset();
    }

    private String stripeWebhook(String eventId, String intentId, long amountReceived, long signedAt, int expectedStatus)
            throws Exception {
        String body = StripeWebhookTestData.succeededBody(eventId, intentId, amountReceived);
        return mvc.perform(post("/api/webhooks/stripe").contentType(MediaType.APPLICATION_JSON)
                .header("Stripe-Signature", StripeWebhookTestData.sign(body, signedAt)).content(body))
                .andExpect(status().is(expectedStatus)).andReturn().getResponse().getContentAsString();
    }

    @Test
    void paymentIntentThenSignedWebhookCreditsTheWallet() throws Exception {
        TestUser user = signUp("stripe-user");
        STRIPE.respond(200, "{\"id\":\"pi_StripeFlow1\",\"object\":\"payment_intent\"}");

        JsonNode intent = createTopUp(user, AMOUNT);

        assertThat(intent.get("provider").asString()).isEqualTo("STRIPE");
        assertThat(STRIPE.last().header("Idempotency-Key")).startsWith("fortpay-");
        assertThat(stripeWebhook("evt_s1", "pi_StripeFlow1", AMOUNT, now(), 200)).contains("CREDITED");
        assertThat(balance(user)).isEqualTo(AMOUNT);
    }

    @Test
    void anUnderpaidIntentIsNeverCredited() throws Exception {
        TestUser user = signUp("stripe-under");
        STRIPE.respond(200, "{\"id\":\"pi_StripeUnder\"}");
        createTopUp(user, AMOUNT);

        assertThat(stripeWebhook("evt_s2", "pi_StripeUnder", AMOUNT - 1, now(), 200)).contains("AMOUNT_MISMATCH");
        assertThat(balance(user)).isZero();
    }

    @Test
    void aStaleSignatureIsRefusedAsAReplay() throws Exception {
        stripeWebhook("evt_s3", "pi_Whatever", AMOUNT, now() - 600, 401);
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }
}
