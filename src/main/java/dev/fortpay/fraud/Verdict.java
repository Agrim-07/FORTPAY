package dev.fortpay.fraud;

/**
 * Part 5: what the fraud check decides about one transfer. Ordered from mildest to strictest, so "the strictest
 * verdict wins" is a simple max() over the enum's order (ordinal).
 * - ALLOW: send it.
 * - CHALLENGE: send it only after a second factor (an authenticator code for this payment: "step-up").
 * - BLOCK: don't send it; the user has to contact support (an incident responder looks at it, playbook PB-03).
 */
public enum Verdict {
    ALLOW,
    CHALLENGE,
    BLOCK;

    public Verdict strictest(Verdict other) {
        return compareTo(other) >= 0 ? this : other;
    }
}
