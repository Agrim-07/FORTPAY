package dev.fortpay.card;

/**
 * Part 8: everything FortPay may keep about a card besides the gateway's token. PCI DSS lets a merchant store the
 * last 4 digits and the expiry; RBI's card-on-file rules (from 1 Oct 2022) allow the last 4 digits and the issuer or
 * brand name, for the customer to recognise the card. Never the number, never the security code.
 */
public record CardDetails(String brand, String last4, int expMonth, int expYear) {
}
