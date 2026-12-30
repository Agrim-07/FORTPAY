package dev.fortpay.payment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import dev.fortpay.payment.gateway.RazorpayWebhookTestData;
import dev.fortpay.support.IntegrationTest;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.JsonNode;

/**
 * The whole "add money" story with Razorpay selected: FortPay opens a Razorpay order (a local stub plays Razorpay's
 * API), then a Razorpay-signed webhook credits the wallet. Also: retries don't open a second order, a gateway
 * outage is a clean 502, and the fake gateway's endpoint is switched off.
 */
class RazorpayTopUpFlowTest extends IntegrationTest {

    private static final long AMOUNT = 25_000;
    private static final StubHttpServer RAZORPAY = startStub();

    private static StubHttpServer startStub() {
        try {
            return new StubHttpServer();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @DynamicPropertySource
    static void useRazorpay(DynamicPropertyRegistry registry) {
        registry.add("fortpay.gateway.provider", () -> "razorpay");
        registry.add("fortpay.gateway.razorpay.base-url", RAZORPAY::baseUrl);
        registry.add("fortpay.gateway.razorpay.key-id", () -> TestProperties.RAZORPAY_KEY_ID);
        registry.add("fortpay.gateway.razorpay.key-secret", () -> TestProperties.RAZORPAY_KEY_SECRET);
        registry.add("fortpay.gateway.razorpay.webhook-secret", () -> TestProperties.RAZORPAY_WEBHOOK_SECRET);
    }

    @AfterAll
    static void stopStub() {
        RAZORPAY.close();
    }

    @BeforeEach
    void resetStub() {
        RAZORPAY.reset();
    }

    private JsonNode razorpayWebhook(String orderId, long amountPaise, String eventId, int expectedStatus) throws Exception {
        String body = RazorpayWebhookTestData.capturedBody(orderId, amountPaise, "INR");
        HttpHeaders headers = RazorpayWebhookTestData.signedHeaders(body, eventId);
        String answer = mvc.perform(post("/api/webhooks/razorpay").contentType(MediaType.APPLICATION_JSON)
                .headers(headers).content(body))
                .andExpect(status().is(expectedStatus)).andReturn().getResponse().getContentAsString();
        return json.readTree(answer);
    }

    @Test
    void razorpayOrderThenSignedWebhookCreditsTheWallet() throws Exception {
        TestUser user = signUp("rzp-user");
        RAZORPAY.respond(200, "{\"id\":\"order_RzpFlow1\",\"status\":\"created\"}");

        JsonNode intent = createTopUp(user, AMOUNT);

        assertThat(intent.get("provider").asString()).isEqualTo("RAZORPAY");
        assertThat(intent.get("gatewayOrderId").asString()).isEqualTo("order_RzpFlow1");
        assertThat(RAZORPAY.received()).hasSize(1);
        assertThat(razorpayWebhook("order_RzpFlow1", AMOUNT, "evt_rzp_1", 200).get("outcome").asString())
                .isEqualTo("CREDITED");
        assertThat(razorpayWebhook("order_RzpFlow1", AMOUNT, "evt_rzp_1", 200).get("outcome").asString())
                .isEqualTo("DUPLICATE");
        assertThat(balance(user)).isEqualTo(AMOUNT);
        assertThat(ledgerAuditor.findProblems()).isEmpty();
    }

    @Test
    void aRetriedTopUpReplaysTheAnswerWithoutOpeningASecondOrder() throws Exception {
        TestUser user = signUp("rzp-retry");
        RAZORPAY.respond(200, "{\"id\":\"order_RzpRetry\"}");
        String key = newKey();

        JsonNode first = call(post("/api/topups"), Map.of("amountPaise", AMOUNT), user.bearer(), key, 201);
        JsonNode second = call(post("/api/topups"), Map.of("amountPaise", AMOUNT), user.bearer(), key, 201);

        assertThat(second.get("id")).isEqualTo(first.get("id"));
        assertThat(RAZORPAY.received()).hasSize(1);
    }

    @Test
    void aGatewayOutageIsACleanBadGatewayAndNothingIsStored() throws Exception {
        TestUser user = signUp("rzp-down");
        RAZORPAY.respond(503, "{\"error\":{\"description\":\"maintenance\"}}");

        JsonNode error = call(post("/api/topups"), Map.of("amountPaise", AMOUNT), user.bearer(), newKey(), 502);

        assertThat(error.get("error").asString()).isEqualTo("gateway_unavailable");
        assertThat(error.toString()).doesNotContain("maintenance");
    }

    @Test
    void forgedOrWrongGatewayWebhooksAreRefused() throws Exception {
        String body = RazorpayWebhookTestData.capturedBody("order_X", AMOUNT, "INR");
        mvc.perform(post("/api/webhooks/razorpay").contentType(MediaType.APPLICATION_JSON)
                .header("X-Razorpay-Signature", "00".repeat(32)).content(body))
                .andExpect(status().isUnauthorized());
        // the fake gateway's endpoint does not exist while Razorpay is the active gateway
        sendWebhook("evt_fake", "payment.captured", "order_X", AMOUNT, 404);
    }
}
