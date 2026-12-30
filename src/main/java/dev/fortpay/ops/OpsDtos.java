package dev.fortpay.ops;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import dev.fortpay.auth.Role;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/** Part 4: JSON shapes for the ops API (incident response). */
public final class OpsDtos {

    private OpsDtos() {
    }

    /** What a responder sees about an account. No secrets, no balances: only what an investigation needs. */
    public record UserSummary(UUID id, String email, Role role, boolean totpEnabled, OffsetDateTime frozenAt,
            String frozenReason, OffsetDateTime createdAt) {
    }

    public record FreezeRequest(@NotBlank @Size(max = 200) String reason) {
    }

    public record RoleRequest(@NotNull Role role) {
    }

    public record SessionsRevoked(UUID userId, int tokensRevoked) {
    }

    public record AuditRow(long id, OffsetDateTime at, UUID userId, String event, String ip, String detail) {
    }

    public record AuditPage(List<AuditRow> events) {
        public AuditPage {
            events = List.copyOf(events);   // an unmodifiable copy: nobody can change the page after it is built
        }
    }
}
