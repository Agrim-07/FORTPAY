package dev.fortpay.card;

import java.util.Map;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import dev.fortpay.common.ApiException;
import dev.fortpay.payment.gateway.Provider;

/**
 * The fake gateway's cards (dev and tests): the same test tokens Stripe documents, so a client written against the
 * fake works against Stripe's test mode unchanged. No network call.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "fake")
public class FakeCardTokens implements CardTokens {

    private static final int TEST_EXPIRY_MONTH = 12;
    private static final int TEST_EXPIRY_YEAR = 2034;
    private static final Map<String, String[]> TEST_CARDS = Map.of(   // token -> brand, last 4 digits
            "pm_card_visa", new String[] {"visa", "4242"},
            "pm_card_mastercard", new String[] {"mastercard", "4444"},
            "pm_card_amex", new String[] {"amex", "8431"});

    @Override
    public Provider provider() {
        return Provider.FAKE;
    }

    @Override
    public CardDetails describe(String token) {
        String[] card = Optional.ofNullable(TEST_CARDS.get(token))
                .orElseThrow(() -> ApiException.badRequest("card_token_unknown", "That card token is not a card at the gateway"));
        return new CardDetails(card[0], card[1], TEST_EXPIRY_MONTH, TEST_EXPIRY_YEAR);
    }
}
