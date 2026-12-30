package dev.fortpay.ledger;

/**
 * Types of ledger account.
 * USER_WALLET: a person's money; can never go below zero.
 * GATEWAY_CLEARING: FortPay's own account for "money the payment gateway owes us"; goes negative on top-ups
 * (that negative number is exactly what the gateway must settle to our bank).
 */
public enum AccountKind {
    USER_WALLET,
    GATEWAY_CLEARING;

    public boolean mayGoNegative() {
        return this == GATEWAY_CLEARING;
    }
}
