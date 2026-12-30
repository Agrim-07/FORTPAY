package dev.fortpay.payment.gateway;

import java.util.Locale;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

import dev.fortpay.config.FortPayProperties;

/**
 * Opens a Stripe PaymentIntent (Stripe's word for an order) through Stripe's API, in TEST mode:
 *   POST {base-url}/v1/payment_intents   (Authorization: Bearer sk_test_..., form-encoded body)
 *   amount=50000&currency=inr&automatic_payment_methods[enabled]=true&metadata[top_up_id]=<our id>
 *   -> {"id": "pi_...", "status": "requires_payment_method", ...}
 * Stripe supports an Idempotency-Key header: if we retry with the same key, Stripe returns the SAME
 * PaymentIntent instead of creating a second one.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "stripe")
public final class StripeGateway implements PaymentGateway {   // final: constructor may refuse settings

    public static final String SECRET_KEY_SETTING = "fortpay.gateway.stripe.secret-key";
    private static final String TEST_KEY_PREFIX = "sk_test_";
    private static final String IDEMPOTENCY_HEADER = "Idempotency-Key";

    private final GatewayHttp http;
    private final RestClient client;

    public StripeGateway(GatewayHttp http, FortPayProperties properties) {
        FortPayProperties.Gateway.Stripe settings = properties.gateway().stripe();
        String secretKey = TestModeKeys.require(SECRET_KEY_SETTING, settings.secretKey(), TEST_KEY_PREFIX);
        this.http = http;
        this.client = http.client(settings.baseUrl(), headers -> headers.setBearerAuth(secretKey));
    }

    @Override
    public Provider provider() {
        return Provider.STRIPE;
    }

    @Override
    public GatewayOrder createOrder(OrderRequest request) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("amount", Long.toString(request.amountPaise()));
        form.add("currency", OrderRequest.CURRENCY.toLowerCase(Locale.ROOT));     // Stripe uses "inr"
        if (request.cardToken() == null) {
            form.add("automatic_payment_methods[enabled]", "true");              // let Stripe offer cards, UPI...
        } else {
            form.add("payment_method", request.cardToken());                     // part 8: a saved card's token
            form.add("confirm", "true");                                         // charge it now; the webhook credits
        }
        form.add("metadata[top_up_id]", request.topUpId().toString());
        return new GatewayOrder(http.sendForId(provider(), client.post()
                .uri("/v1/payment_intents")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .header(IDEMPOTENCY_HEADER, request.idempotencyKey())
                .body(form)));
    }
}
