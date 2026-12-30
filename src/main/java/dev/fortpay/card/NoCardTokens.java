package dev.fortpay.card;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import dev.fortpay.common.ApiException;
import dev.fortpay.payment.gateway.Provider;

/**
 * Razorpay: saving cards there needs a Razorpay customer and RBI card-on-file consent screens on Razorpay's own
 * checkout, which FortPay doesn't build. So with Razorpay active, saved cards are switched off with a clear answer
 * instead of half-working (customers still pay by card on Razorpay's checkout page).
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "razorpay")
public class NoCardTokens implements CardTokens {

    @Override
    public Provider provider() {
        return Provider.RAZORPAY;
    }

    @Override
    public CardDetails describe(String token) {
        throw ApiException.badRequest("saved_cards_not_supported", "Saved cards need the Stripe gateway");
    }
}
