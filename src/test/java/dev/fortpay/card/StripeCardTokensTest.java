package dev.fortpay.card;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import dev.fortpay.common.ApiException;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.gateway.GatewayException;
import dev.fortpay.payment.gateway.GatewayHttp;
import dev.fortpay.payment.gateway.Provider;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;

import tools.jackson.databind.json.JsonMapper;

/** Part 8: Stripe's answers about a card token, against a local stub (stripe-mock knows every token, so it can't). */
class StripeCardTokensTest {

    private static StubHttpServer stripe;
    private StripeCardTokens tokens;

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
        tokens = new StripeCardTokens(new GatewayHttp(properties, JsonMapper.builder().build()), properties);
    }

    @Test
    void readsOnlyBrandLastFourAndExpiry() {
        stripe.respond(200, "{\"id\":\"pm_1\",\"card\":{\"brand\":\"visa\",\"last4\":\"4242\",\"exp_month\":12,"
                + "\"exp_year\":2030,\"fingerprint\":\"abc\"}}");

        assertThat(tokens.describe("pm_1")).isEqualTo(new CardDetails("visa", "4242", 12, 2030));
        assertThat(stripe.last().path()).isEqualTo("/v1/payment_methods/pm_1");
    }

    @Test
    void aTokenStripeDoesNotKnowIsTheCustomersMistakeNotAnOutage() {
        stripe.respond(404, "{\"error\":{\"code\":\"resource_missing\"}}");

        assertThatThrownBy(() -> tokens.describe("pm_nope"))
                .isInstanceOf(ApiException.class)
                .isNotInstanceOf(GatewayException.class)
                .satisfies(e -> assertThat(((ApiException) e).code()).isEqualTo("card_token_unknown"));
    }

    @Test
    void aStripeOutageStaysAGatewayError() {
        stripe.respond(500, "{}");

        assertThatThrownBy(() -> tokens.describe("pm_1")).isInstanceOf(GatewayException.class);
    }
}
