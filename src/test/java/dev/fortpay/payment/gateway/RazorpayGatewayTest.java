package dev.fortpay.payment.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.config.FortPayProperties.Gateway;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

/** What FortPay sends to Razorpay's Orders API, and how it copes when Razorpay misbehaves (against a local stub). */
class RazorpayGatewayTest {

    private static final ObjectMapper JSON = JsonMapper.builder().build();
    private static StubHttpServer razorpay;
    private RazorpayGateway gateway;

    @BeforeAll
    static void startStub() throws Exception {
        razorpay = new StubHttpServer();
    }

    @AfterAll
    static void stopStub() {
        razorpay.close();
    }

    @BeforeEach
    void setUp() {
        razorpay.reset();
        FortPayProperties properties = TestProperties.withGateway(TestProperties.gateway(Provider.RAZORPAY, razorpay.baseUrl()));
        gateway = new RazorpayGateway(new GatewayHttp(properties, JSON), properties);
    }

    @Test
    void createsAnOrderWithBasicAuthAndTheAmountInPaise() {
        razorpay.respond(200, "{\"id\":\"order_Test123\",\"status\":\"created\",\"amount\":50000}");
        UUID topUpId = UUID.randomUUID();

        GatewayOrder order = gateway.createOrder(new OrderRequest(topUpId, 50_000, "key-1"));

        assertThat(order.orderId()).isEqualTo("order_Test123");
        StubHttpServer.Received request = razorpay.last();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.path()).isEqualTo("/v1/orders");
        String expectedAuth = "Basic " + Base64.getEncoder().encodeToString(
                (TestProperties.RAZORPAY_KEY_ID + ":" + TestProperties.RAZORPAY_KEY_SECRET).getBytes(StandardCharsets.UTF_8));
        assertThat(request.header("Authorization")).isEqualTo(expectedAuth);
        JsonNode body = JSON.readTree(request.body());
        assertThat(body.path("amount").asLong()).isEqualTo(50_000);
        assertThat(body.path("currency").asString()).isEqualTo("INR");
        assertThat(body.path("receipt").asString()).isEqualTo(topUpId.toString());
        assertThat(body.path("notes").path("top_up_id").asString()).isEqualTo(topUpId.toString());
    }

    @Test
    void anErrorStatusBecomesAGatewayExceptionWithoutRazorpaysText() {
        razorpay.respond(400, "{\"error\":{\"code\":\"BAD_REQUEST_ERROR\",\"description\":\"internal detail\"}}");

        assertThatThrownBy(() -> gateway.createOrder(new OrderRequest(UUID.randomUUID(), 100, "key-2")))
                .isInstanceOf(GatewayException.class)
                .hasMessageNotContaining("internal detail");
    }

    @Test
    void anAnswerWithoutAnIdIsAFailure() {
        razorpay.respond(200, "{\"status\":\"created\"}");

        assertThatThrownBy(() -> gateway.createOrder(new OrderRequest(UUID.randomUUID(), 100, "key-3")))
                .isInstanceOf(GatewayException.class);
    }

    @Test
    void aSlowGatewayTimesOutInsteadOfHangingTheRequest() {
        razorpay.respond(200, "{\"id\":\"order_late\"}");
        razorpay.respondSlowly(Duration.ofSeconds(4));                 // read timeout in TestProperties is 2 s
        long started = System.nanoTime();

        assertThatThrownBy(() -> gateway.createOrder(new OrderRequest(UUID.randomUUID(), 100, "key-4")))
                .isInstanceOf(GatewayException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(4));
    }

    @Test
    void refusesToStartWithALiveKey() {
        Gateway live = new Gateway(Provider.RAZORPAY, Duration.ofMinutes(5), Duration.ofSeconds(1), Duration.ofSeconds(1),
                // nosemgrep: fortpay-live-gateway-key - a made-up live-looking key, to prove FortPay refuses it
                new Gateway.Razorpay(razorpay.baseUrl(), "rzp_live_RealMoney", "secret", "whsecret"),
                new Gateway.Stripe(null, null, null));
        FortPayProperties properties = TestProperties.withGateway(live);

        assertThatThrownBy(() -> new RazorpayGateway(new GatewayHttp(properties, JSON), properties))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TEST-mode");
    }
}
