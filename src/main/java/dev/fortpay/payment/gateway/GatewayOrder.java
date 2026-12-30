package dev.fortpay.payment.gateway;

/**
 * The gateway's answer: its id for the order (Razorpay "order_...", Stripe "pi_...", fake "order_test_...").
 * Fits in: stored as payment_intents.gateway_order_id; the gateway's webhook later names this id.
 */
public record GatewayOrder(String orderId) {
}
