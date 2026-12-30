package dev.fortpay.payment.gateway;

import java.util.Map;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import dev.fortpay.config.FortPayProperties;

/**
 * Opens a Razorpay order through Razorpay's Orders API, in TEST mode:
 *   POST {base-url}/v1/orders   (HTTP Basic auth: key id + key secret)
 *   {"amount": 50000, "currency": "INR", "receipt": "<our top-up id>", "notes": {"top_up_id": "<same>"}}
 *   -> {"id": "order_...", "status": "created", ...}
 * The customer then pays on Razorpay Checkout using that order id, and Razorpay calls our webhook.
 * Razorpay has no idempotency header for orders, so a retried request can open a second, unpaid order. That is
 * harmless (unpaid orders are never captured or credited); TopUpService avoids most retries anyway.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "razorpay")
public final class RazorpayGateway implements PaymentGateway {   // final: constructor may refuse settings

    static final String KEY_ID_SETTING = "fortpay.gateway.razorpay.key-id";
    private static final String TEST_KEY_PREFIX = "rzp_test_";

    private final GatewayHttp http;
    private final RestClient client;

    public RazorpayGateway(GatewayHttp http, FortPayProperties properties) {
        FortPayProperties.Gateway.Razorpay settings = properties.gateway().razorpay();
        String keyId = TestModeKeys.require(KEY_ID_SETTING, settings.keyId(), TEST_KEY_PREFIX);
        String keySecret = TestModeKeys.requirePresent("fortpay.gateway.razorpay.key-secret", settings.keySecret());
        this.http = http;
        this.client = http.client(settings.baseUrl(), headers -> headers.setBasicAuth(keyId, keySecret));
    }

    @Override
    public Provider provider() {
        return Provider.RAZORPAY;
    }

    @Override
    public GatewayOrder createOrder(OrderRequest request) {
        String topUpId = request.topUpId().toString();          // 36 characters; Razorpay allows a 40-character receipt
        Map<String, Object> body = Map.of(
                "amount", request.amountPaise(),                // Razorpay amounts are in paise too
                "currency", OrderRequest.CURRENCY,
                "receipt", topUpId,
                "notes", Map.of("top_up_id", topUpId));          // shows in Razorpay's dashboard: helps reconciliation
        return new GatewayOrder(http.sendForId(provider(), client.post()
                .uri("/v1/orders")
                .contentType(MediaType.APPLICATION_JSON)
                .body(http.toJson(body))));
    }
}
