package dev.fortpay.payment;

/** What happened to a (correctly signed) webhook. Returned to the gateway and useful in logs and tests. */
public enum WebhookOutcome {
    CREDITED,             // wallet topped up
    MARKED_FAILED,        // payment failed at the gateway; nothing credited
    AMOUNT_MISMATCH,      // gateway amount/currency != intent's: refuse to credit, flag for review
    DUPLICATE,            // same event id seen before (gateways retry): ignored safely
    ALREADY_FINAL,        // intent already captured/failed by an earlier event
    UNKNOWN_ORDER,        // no intent with that order id at that gateway
    IGNORED_TYPE          // an event type we don't handle
}
