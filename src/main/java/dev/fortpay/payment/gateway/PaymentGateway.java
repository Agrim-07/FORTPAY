package dev.fortpay.payment.gateway;

/**
 * Opens an "order" at a payment gateway: the gateway's record of "this customer is about to pay X".
 * The customer then pays on the gateway's own checkout page, and the gateway tells us the result by webhook.
 * Fits in: TopUpService depends only on this interface (Dependency Inversion). FakeGateway, RazorpayGateway
 * and StripeGateway implement it (Strategy pattern), and adding another gateway means adding one class,
 * not editing TopUpService (Open/Closed). Exactly one implementation exists at runtime.
 */
public interface PaymentGateway {

    Provider provider();

    /**
     * @throws GatewayException if the gateway can't be reached, is too slow, or refuses the request
     */
    GatewayOrder createOrder(OrderRequest request);
}
