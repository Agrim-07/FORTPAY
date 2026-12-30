package dev.fortpay.common;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Part 8: what counts as a card number, and what must NOT (so normal requests aren't refused). */
class CardNumbersTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "4242424242424242",                    // Visa test card, plain
        "rent, card 4242 4242 4242 4242 thanks", // grouped by spaces inside free text
        "5555-5555-5555-4444",                 // Mastercard, dashes
        "378282246310005",                     // Amex, 15 digits
        "6521 1111 1111 1110",                 // a RuPay-range number that passes Luhn
        "2223003122003222"                     // Mastercard 2-series
    })
    void findsCardNumbers(String text) {
        assertThat(CardNumbers.containsCardNumber(text)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "4242424242424241",                    // right shape, wrong checksum
        "9876543210",                          // a phone number
        "amount 250000 paise",                 // money
        "123456",                              // an authenticator code
        "1111222233334444",                    // starts with 1: no card network
        "8f3c2b1a-4242-4242-4242-424242424242", // a UUID full of 4s
        "42424242424242424242424242",          // too long to be a card
        "4242 4242",                           // too short
        ""
    })
    void leavesOtherNumbersAlone(String text) {
        assertThat(CardNumbers.containsCardNumber(text)).isFalse();
    }

    @Test
    void masksAllButTheLastFourDigits() {
        assertThat(CardNumbers.mask("paid with 4242 4242 4242 4242 today")).isEqualTo("paid with ************4242 today");
        assertThat(CardNumbers.mask("order 123456 ok")).isEqualTo("order 123456 ok");
        assertThat(CardNumbers.mask(null)).isNull();
    }
}
