package dev.fortpay.payment.gateway;

/**
 * The JSON body of a FAKE-gateway webhook (the format from part 1), e.g.
 * {"id":"evt_123","type":"payment.captured","data":{"orderId":"order_test_...","amountPaise":50000}}
 * Fits in: written by DevGatewaySimulator and tests, read by FakeGatewayWebhook.
 */
public record FakeGatewayEvent(String id, String type, Data data) {

    public static final String CAPTURED = "payment.captured";
    public static final String FAILED = "payment.failed";

    public record Data(String orderId, long amountPaise) {
    }
}
