package dev.fortpay.payment.gateway;

import java.util.UUID;

/**
 * What we ask the gateway for: an order for amountPaise rupees-in-paise, tagged with our own top-up id.
 * idempotencyKey lets a gateway that supports it (Stripe) return the SAME order if we retry a request that
 * timed out, instead of opening a second one.
 * cardToken (part 8, may be null): a saved card's gateway token, to charge that card at once instead of sending the
 * customer to the checkout page. Never a card number.
 */
public record OrderRequest(UUID topUpId, long amountPaise, String idempotencyKey, String cardToken) {

    /** An order paid on the gateway's own checkout page (parts 1 to 7). */
    public OrderRequest(UUID topUpId, long amountPaise, String idempotencyKey) {
        this(topUpId, amountPaise, idempotencyKey, null);
    }

    /** FortPay is an Indian-rupee wallet. ISO 4217 code, as both gateways expect (Stripe wants it lower-case). */
    public static final String CURRENCY = "INR";

    public OrderRequest {
        if (amountPaise <= 0) {
            throw new IllegalArgumentException("amountPaise must be positive");
        }
    }
}
