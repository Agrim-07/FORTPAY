package dev.fortpay.payment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import dev.fortpay.support.IntegrationTest;
import tools.jackson.databind.JsonNode;

/** Adding money: only a correctly signed, fresh, first-time, right-amount webhook credits a wallet. */
class TopUpWebhookTest extends IntegrationTest {

    private static final long AMOUNT = 25_000;

    @AfterEach
    void ledgerStillBalances() {
        assertThat(ledgerAuditor.findProblems()).isEmpty();
    }

    @Test
    void signedCaptureCreditsWalletExactlyOnce() throws Exception {
        TestUser user = signUp("payer");
        JsonNode intent = createTopUp(user, AMOUNT);
        assertThat(intent.get("status").asString()).isEqualTo("CREATED");
        assertThat(balance(user)).isZero();

        String order = intent.get("gatewayOrderId").asString();
        assertThat(sendWebhook("evt_a_" + order, "payment.captured", order, AMOUNT, 200).get("outcome").asString())
                .isEqualTo("CREDITED");
        assertThat(sendWebhook("evt_a_" + order, "payment.captured", order, AMOUNT, 200).get("outcome").asString())
                .isEqualTo("DUPLICATE");
        assertThat(sendWebhook("evt_b_" + order, "payment.captured", order, AMOUNT, 200).get("outcome").asString())
                .isEqualTo("ALREADY_FINAL");

        assertThat(balance(user)).isEqualTo(AMOUNT);
        JsonNode stored = call(get("/api/topups/" + intent.get("id").asString()), null, user.bearer(), null, 200);
        assertThat(stored.get("status").asString()).isEqualTo("CAPTURED");
    }

    @Test
    void wrongAmountIsNeverCredited() throws Exception {
        TestUser user = signUp("payer");
        String order = createTopUp(user, AMOUNT).get("gatewayOrderId").asString();
        assertThat(sendWebhook("evt_" + order, "payment.captured", order, AMOUNT * 100, 200).get("outcome").asString())
                .isEqualTo("AMOUNT_MISMATCH");
        assertThat(balance(user)).isZero();
    }

    @Test
    void badSignatureIsRejectedBeforeAnythingHappens() throws Exception {
        TestUser user = signUp("payer");
        String order = createTopUp(user, AMOUNT).get("gatewayOrderId").asString();
        String body = "{\"id\":\"evt_forged\",\"type\":\"payment.captured\",\"data\":{\"orderId\":\"" + order
                + "\",\"amountPaise\":" + AMOUNT + "}}";
        mvc.perform(post("/api/webhooks/gateway").contentType(MediaType.APPLICATION_JSON)
                .header(WebhookSignature.HEADER, "t=" + clock.instant().getEpochSecond() + ",v1=" + "ab".repeat(32))
                .content(body))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/webhooks/gateway").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isUnauthorized());
        assertThat(balance(user)).isZero();
    }

    @Test
    void failedPaymentMarksIntentFailedAndUnknownOrdersAreIgnored() throws Exception {
        TestUser user = signUp("payer");
        JsonNode intent = createTopUp(user, AMOUNT);
        String order = intent.get("gatewayOrderId").asString();
        assertThat(sendWebhook("evt_f_" + order, "payment.failed", order, AMOUNT, 200).get("outcome").asString())
                .isEqualTo("MARKED_FAILED");
        assertThat(sendWebhook("evt_u_" + order, "payment.captured", "order_test_unknown", AMOUNT, 200)
                .get("outcome").asString()).isEqualTo("UNKNOWN_ORDER");
        assertThat(balance(user)).isZero();
    }

    @Test
    void topUpAboveLimitIsRejected() throws Exception {
        TestUser user = signUp("whale");
        call(post("/api/topups"), java.util.Map.of("amountPaise", 10_000_001), user.bearer(), newKey(), 422);
    }
}
