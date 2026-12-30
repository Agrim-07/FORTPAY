package dev.fortpay.ledger;

/** The business reason for a journal entry (matches the CHECK constraint in V1__wallet_schema.sql). */
public enum EntryKind {
    TOPUP,
    TRANSFER,
    REFUND
}
