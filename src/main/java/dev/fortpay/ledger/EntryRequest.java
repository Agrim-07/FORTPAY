package dev.fortpay.ledger;

import java.util.UUID;

/**
 * "Move amountPaise from one account to another, for this reason."
 * Fits in: wallet and payment services build one of these and hand it to LedgerService.post().
 * The compact constructor (the block with no parameter list) validates on creation, so an invalid
 * request object can never exist.
 */
public record EntryRequest(
        EntryKind kind,
        UUID fromAccountId,
        UUID toAccountId,
        long amountPaise,
        UUID initiatedBy,
        UUID relatedEntryId,
        String note) {

    public EntryRequest {
        if (amountPaise <= 0) {
            throw new IllegalArgumentException("amountPaise must be positive");
        }
        if (fromAccountId.equals(toAccountId)) {
            throw new IllegalArgumentException("from and to accounts must differ");
        }
    }
}
