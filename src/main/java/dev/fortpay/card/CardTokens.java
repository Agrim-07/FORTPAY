package dev.fortpay.card;

import dev.fortpay.payment.gateway.Provider;

/**
 * Part 8: asks the active gateway what card a token stands for. The customer's browser or app gives the card number
 * to the gateway directly (Stripe.js, Razorpay's checkout) and gets back a token like "pm_..."; FortPay only ever
 * sees that token (tokenisation: the card data stays with the gateway, outside FortPay's PCI DSS scope).
 * Fits in: one implementation per gateway, picked by fortpay.gateway.provider like PaymentGateway (Strategy).
 */
public interface CardTokens {

    Provider provider();

    /**
     * @throws dev.fortpay.common.ApiException 400 if the gateway doesn't know the token, or doesn't support saved cards
     * @throws dev.fortpay.payment.gateway.GatewayException if the gateway can't be reached
     */
    CardDetails describe(String token);
}
