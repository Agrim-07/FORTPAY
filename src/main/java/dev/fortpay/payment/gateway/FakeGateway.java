package dev.fortpay.payment.gateway;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import dev.fortpay.common.Crypto;

/**
 * The built-in test gateway from part 1: makes up an order id locally, no network call.
 * Fits in: active when fortpay.gateway.provider=fake (the default for dev and tests). Webhooks for it come from
 * DevGatewaySimulator or from tests, signed with fortpay.secrets.webhook-key. ProdSafetyCheck refuses it in prod.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "fake")
public class FakeGateway implements PaymentGateway {

    private static final String ORDER_PREFIX = "order_test_";

    @Override
    public Provider provider() {
        return Provider.FAKE;
    }

    @Override
    public GatewayOrder createOrder(OrderRequest request) {
        return new GatewayOrder(ORDER_PREFIX + Crypto.randomToken());
    }
}
