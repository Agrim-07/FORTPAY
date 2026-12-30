package dev.fortpay.card;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

import dev.fortpay.common.ApiException;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.gateway.GatewayException;
import dev.fortpay.payment.gateway.GatewayHttp;
import dev.fortpay.payment.gateway.Provider;
import dev.fortpay.payment.gateway.StripeGateway;
import dev.fortpay.payment.gateway.TestModeKeys;

import tools.jackson.databind.JsonNode;

/**
 * Reads a Stripe PaymentMethod (test mode): GET {base-url}/v1/payment_methods/{token}
 *   -> {"id": "pm_...", "type": "card", "card": {"brand": "visa", "last4": "4242", "exp_month": 12, "exp_year": 2030}}
 * Only those four fields are kept. Stripe never returns the full number to a server: that is the point.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "stripe")
public final class StripeCardTokens implements CardTokens {   // final: constructor may refuse settings

    private static final String TEST_KEY_PREFIX = "sk_test_";

    private final GatewayHttp http;
    private final RestClient client;

    public StripeCardTokens(GatewayHttp http, FortPayProperties properties) {
        FortPayProperties.Gateway.Stripe settings = properties.gateway().stripe();
        String secretKey = TestModeKeys.require(StripeGateway.SECRET_KEY_SETTING, settings.secretKey(), TEST_KEY_PREFIX);
        this.http = http;
        this.client = http.client(settings.baseUrl(), headers -> headers.setBearerAuth(secretKey));
    }

    @Override
    public Provider provider() {
        return Provider.STRIPE;
    }

    @Override
    public CardDetails describe(String token) {
        JsonNode card = fetch(token).path("card");
        if (!card.isObject()) {
            throw unknownToken();
        }
        return new CardDetails(card.path("brand").asString(""), card.path("last4").asString(""),
                card.path("exp_month").asInt(), card.path("exp_year").asInt());
    }

    /**
     * Stripe answers 404 (no such PaymentMethod) or 400 for a token it doesn't know: that is the customer's mistake
     * (400 card_token_unknown), not an outage. Any other failure stays a 502 gateway_unavailable.
     * (Found while documenting part 8: the first version turned every Stripe error into a 502.)
     */
    private JsonNode fetch(String token) {
        try {
            return http.sendForJson(provider(), client.get().uri("/v1/payment_methods/{id}", token));
        } catch (GatewayException e) {
            if (stripeRefusedTheToken(e)) {
                throw unknownToken();
            }
            throw e;
        }
    }

    private static boolean stripeRefusedTheToken(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof HttpClientErrorException clientError) {
                int status = clientError.getStatusCode().value();
                return status == HttpStatus.NOT_FOUND.value() || status == HttpStatus.BAD_REQUEST.value();
            }
        }
        return false;
    }

    private static ApiException unknownToken() {
        return ApiException.badRequest("card_token_unknown", "That card token is not a card at the gateway");
    }
}
