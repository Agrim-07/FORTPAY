package dev.fortpay.ledger;

import java.time.OffsetDateTime;
import java.util.UUID;

/** The result of posting an entry: its id, time and both balances right after it. */
public record PostedEntry(UUID entryId, OffsetDateTime createdAt, long fromBalanceAfter, long toBalanceAfter) {
}
