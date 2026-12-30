package dev.fortpay.payment.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import dev.fortpay.card.CardDetails;
import dev.fortpay.card.StripeCardTokens;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.support.TestProperties;

import tools.jackson.databind.json.JsonMapper;

/**
 * Contract test: sends our real PaymentIntent request to stripe-mock, Stripe's official mock server, which checks
 * every request against Stripe's published API definition (OpenAPI) and rejects unknown or wrongly-shaped
 * parameters. If our request ever drifts from what Stripe accepts, this test fails, with no Stripe account needed.
 * (Razorpay publishes no such mock; RazorpayGatewayTest checks our request shape against their docs instead.)
 * Needs Docker, like the other container tests.
 */
@Testcontainers
class StripeMockContractTest {

    private static final int STRIPE_MOCK_HTTP_PORT = 12111;

    @Container
    private static final GenericContainer<?> STRIPE_MOCK = new GenericContainer<>("stripe/stripe-mock:v0.208.0")
            .withExposedPorts(STRIPE_MOCK_HTTP_PORT)
            .waitingFor(Wait.forListeningPort());

    @Test
    void stripeAcceptsOurPaymentIntentRequest() {
        GatewayOrder order = gateway().createOrder(new OrderRequest(UUID.randomUUID(), 50_000, "fortpay-contract-test"));

        assertThat(order.orderId()).startsWith("pi_");
    }

    @Test
    void stripeAcceptsOurSavedCardPaymentIntentRequest() {   // part 8: payment_method + confirm, no automatic methods
        GatewayOrder order = gateway().createOrder(
                new OrderRequest(UUID.randomUUID(), 50_000, "fortpay-contract-card", "pm_card_visa"));

        assertThat(order.orderId()).startsWith("pi_");
    }

    @Test
    void stripeDescribesASavedCardWithoutItsNumber() {   // part 8: GET /v1/payment_methods/{id}
        CardDetails card = new StripeCardTokens(new GatewayHttp(properties(), JsonMapper.builder().build()), properties())
                .describe("pm_card_visa");

        assertThat(card.brand()).matches("[a-z_]+");
        assertThat(card.last4()).matches("\\d{4}");
        assertThat(card.expMonth()).isBetween(1, 12);
    }

    private static StripeGateway gateway() {
        return new StripeGateway(new GatewayHttp(properties(), JsonMapper.builder().build()), properties());
    }

    private static FortPayProperties properties() {
        String baseUrl = "http://" + STRIPE_MOCK.getHost() + ":" + STRIPE_MOCK.getMappedPort(STRIPE_MOCK_HTTP_PORT);
        return TestProperties.withGateway(TestProperties.gateway(Provider.STRIPE, baseUrl));
    }
}
