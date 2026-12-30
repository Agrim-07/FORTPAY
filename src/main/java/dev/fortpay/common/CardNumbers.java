package dev.fortpay.common;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Part 8 (PCI DSS): finds payment card numbers (PANs) in text, so FortPay can refuse them and never store or log one.
 * A PAN here is 13 to 19 digits that start with 2 to 6 (Mastercard 2/5, Amex 3, Visa 4, RuPay/Discover 6; 1 and
 * 7 to 9 are not card networks) and pass the Luhn checksum, written plain or in groups split by single spaces or
 * dashes ("4242 4242 4242 4242"). The checksum is what keeps phone numbers, amounts and ids from matching: only about
 * 1 in 10 random digit strings passes it, and the length and first-digit rules remove most of the rest.
 * Known limit: a 13 to 19 digit number that starts with 2 to 6 and happens to pass Luhn (an epoch time in
 * milliseconds, say) is refused too. FortPay's own APIs never take such numbers; webhooks, which might, are not
 * checked (CardDataFilter).
 */
public final class CardNumbers {

    private static final int MIN_DIGITS = 13;
    private static final int MAX_DIGITS = 19;
    private static final int VISIBLE_DIGITS = 4;      // PCI DSS 3.4.1: at most the BIN (first 6) and last 4 may show
    private static final int LUHN_MODULUS = 10;

    /** Digit runs that may be split by ONE space or dash between digits; never part of a longer number. */
    private static final Pattern CANDIDATE = Pattern.compile("(?<![\\d-])[2-6](?:[ -]?\\d){12,18}(?![\\d]|-\\d)");

    private CardNumbers() {
    }

    public static boolean containsCardNumber(String text) {
        if (text == null) {
            return false;
        }
        Matcher candidates = CANDIDATE.matcher(text);
        while (candidates.find()) {
            if (isCardNumber(candidates.group())) {
                return true;
            }
        }
        return false;
    }

    /** "card 4242 4242 4242 4242 ok" -> "card ************4242 ok". Text without a card number comes back unchanged. */
    public static String mask(String text) {
        if (text == null) {
            return null;
        }
        Matcher candidates = CANDIDATE.matcher(text);
        StringBuilder out = new StringBuilder();
        while (candidates.find()) {
            String digits = digitsOf(candidates.group());
            String replacement = isCardNumber(candidates.group())
                    ? "*".repeat(digits.length() - VISIBLE_DIGITS) + digits.substring(digits.length() - VISIBLE_DIGITS)
                    : candidates.group();
            candidates.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        candidates.appendTail(out);
        return out.toString();
    }

    static boolean isCardNumber(String candidate) {
        String digits = digitsOf(candidate);
        return digits.length() >= MIN_DIGITS && digits.length() <= MAX_DIGITS && luhnValid(digits);
    }

    /** Luhn (mod 10): from the right, double every second digit (subtract 9 if over 9); the sum ends in 0. */
    static boolean luhnValid(String digits) {
        int sum = 0;
        boolean doubleIt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int digit = digits.charAt(i) - '0';
            if (doubleIt) {
                digit *= 2;
                if (digit > LUHN_MODULUS - 1) {
                    digit -= LUHN_MODULUS - 1;
                }
            }
            sum += digit;
            doubleIt = !doubleIt;
        }
        return sum % LUHN_MODULUS == 0;
    }

    private static String digitsOf(String candidate) {
        return candidate.replaceAll("[ -]", "");
    }
}
