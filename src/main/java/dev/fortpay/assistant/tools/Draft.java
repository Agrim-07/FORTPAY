package dev.fortpay.assistant.tools;

import java.time.OffsetDateTime;
import java.util.UUID;

/** A payment the assistant prepared and the customer hasn't confirmed yet (table assistant_drafts). */
public record Draft(UUID id, UUID userId, String toEmail, long amountPaise, String note, String status,
        OffsetDateTime createdAt, OffsetDateTime expiresAt) {
}
