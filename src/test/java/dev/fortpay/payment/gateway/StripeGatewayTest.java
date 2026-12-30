package dev.fortpay.payment.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.config.FortPayProperties.Gateway;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.json.JsonMapper;

/** What FortPay sends to Stripe's PaymentIntents API (against a local stub). */
class StripeGatewayTest {

    private static StubHttpServer stripe;
    private StripeGateway gateway;

    @BeforeAll
    static void startStub() throws Exception {
        stripe = new StubHttpServer();
    }

    @AfterAll
    static void stopStub() {
        stripe.close();
    }

    @BeforeEach
    void setUp() {
        stripe.reset();
        FortPayProperties properties = TestProperties.withGateway(TestProperties.gateway(Provider.STRIPE, stripe.baseUrl()));
        gateway = new StripeGateway(new GatewayHttp(properties, JsonMapper.builder().build()), properties);
    }

    @Test
    void createsAPaymentIntentWithBearerAuthFormBodyAndIdempotencyKey() {
        stripe.respond(200, "{\"id\":\"pi_Test123\",\"object\":\"payment_intent\"}");
        UUID topUpId = UUID.randomUUID();

        GatewayOrder order = gateway.createOrder(new OrderRequest(topUpId, 50_000, "fortpay-abc"));

        assertThat(order.orderId()).isEqualTo("pi_Test123");
        StubHttpServer.Received request = stripe.last();
        assertThat(request.path()).isEqualTo("/v1/payment_intents");
        assertThat(request.header("Authorization")).isEqualTo("Bearer " + TestProperties.STRIPE_SECRET_KEY);
        assertThat(request.header("Idempotency-Key")).isEqualTo("fortpay-abc");
        assertThat(request.header("Content-Type")).startsWith("application/x-www-form-urlencoded");
        String form = URLDecoder.decode(request.body(), StandardCharsets.UTF_8);
        assertThat(form).contains("amount=50000", "currency=inr", "automatic_payment_methods[enabled]=true",
                "metadata[top_up_id]=" + topUpId);
    }

    @Test
    void aCardErrorOrOutageBecomesAGatewayException() {
        stripe.respond(500, "{\"error\":{\"message\":\"internal\"}}");

        assertThatThrownBy(() -> gateway.createOrder(new OrderRequest(UUID.randomUUID(), 100, "k")))
                .isInstanceOf(GatewayException.class);
    }

    @Test
    void refusesToStartWithALiveKey() {
        Gateway live = new Gateway(Provider.STRIPE, Duration.ofMinutes(5), Duration.ofSeconds(1), Duration.ofSeconds(1),
                new Gateway.Razorpay(null, null, null, null),
                // nosemgrep: fortpay-live-gateway-key - a made-up live-looking key, to prove FortPay refuses it
                new Gateway.Stripe(stripe.baseUrl(), "sk_live_RealMoney", "whsec_x"));
        FortPayProperties properties = TestProperties.withGateway(live);

        assertThatThrownBy(() -> new StripeGateway(new GatewayHttp(properties, JsonMapper.builder().build()), properties))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("sk_test_");
    }
}
