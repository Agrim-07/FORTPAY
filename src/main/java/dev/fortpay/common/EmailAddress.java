package dev.fortpay.common;

import java.util.Locale;

/**
 * Puts an email address into one canonical form (trimmed, lower-case).
 * Fits in: without this, "A@x.com" and "a@x.com" could become two accounts, or an OTP sent to one
 * spelling could be checked against the other. Locale.ROOT avoids the Turkish "I" lower-casing trap.
 * mask() (part 2) shortens an address for logs, so operators can still tell deliveries apart without the
 * log file becoming a list of customers' emails (data minimisation).
 */
public final class EmailAddress {

    private EmailAddress() {
    }

    /** Characters kept from the start of the local part when masking. */
    private static final int VISIBLE_CHARS = 2;

    public static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    /** "agrim@example.com" -> "ag***@example.com"; anything without an @ -> "***". */
    public static String mask(String email) {
        int at = email == null ? -1 : email.lastIndexOf('@');
        if (at < 1) {
            return "***";
        }
        return email.substring(0, Math.min(VISIBLE_CHARS, at)) + "***" + email.substring(at);
    }
}
