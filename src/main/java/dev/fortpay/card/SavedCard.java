package dev.fortpay.card;

import java.time.OffsetDateTime;
import java.util.UUID;

/** A saved card as the customer sees it (GET /api/cards). The gateway token is deliberately NOT in here. */
public record SavedCard(UUID id, String brand, String last4, int expMonth, int expYear, OffsetDateTime createdAt) {
}
