package dev.fortpay.ops;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import dev.fortpay.auth.Role;
import dev.fortpay.ops.OpsDtos.AuditRow;
import dev.fortpay.ops.OpsDtos.UserSummary;

/**
 * Part 4: the SQL behind the ops API: look accounts up, freeze them, change roles, read the audit trail.
 * Fits in: only OpsService calls it. Each write is ONE conditional UPDATE ("... WHERE frozen_at IS NULL"), so two
 * responders clicking "freeze" at the same moment can't both succeed and write two audit rows.
 */
@Repository
public class OpsRepository {

    private static final String SELECT_SUMMARY =
            "SELECT id, email, role, totp_enabled, frozen_at, frozen_reason, created_at FROM users ";

    private final JdbcClient jdbc;

    public OpsRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    Optional<UserSummary> findByEmail(String email) {
        return jdbc.sql(SELECT_SUMMARY + "WHERE email = :email").param("email", email).query(UserSummary.class).optional();
    }

    Optional<UserSummary> findById(UUID id) {
        return jdbc.sql(SELECT_SUMMARY + "WHERE id = :id").param("id", id).query(UserSummary.class).optional();
    }

    /** @return true if the account was active and is frozen now; false if it was already frozen */
    boolean freeze(UUID id, String reason, OffsetDateTime now) {
        return jdbc.sql("UPDATE users SET frozen_at = :now, frozen_reason = :reason WHERE id = :id AND frozen_at IS NULL")
                .param("now", now)
                .param("reason", reason)
                .param("id", id)
                .update() == 1;
    }

    /** @return true if the account was frozen and is active again */
    /** Part 8: a closed account stays frozen for good (its owner wiped it; there is nobody to give it back to). */
    boolean isClosed(UUID id) {
        return jdbc.sql("SELECT closed_at IS NOT NULL FROM users WHERE id = :id").param("id", id).query(Boolean.class)
                .optional().orElse(false);
    }

    boolean unfreeze(UUID id) {
        return jdbc.sql("UPDATE users SET frozen_at = NULL, frozen_reason = NULL WHERE id = :id AND frozen_at IS NOT NULL"
                        + " AND closed_at IS NULL")
                .param("id", id)
                .update() == 1;
    }

    /** @return the role the user had before, if the user exists */
    Optional<Role> changeRole(UUID id, Role role) {
        Optional<Role> before = jdbc.sql("SELECT role FROM users WHERE id = :id FOR UPDATE")
                .param("id", id)
                .query(Role.class)
                .optional();
        before.ifPresent(old -> jdbc.sql("UPDATE users SET role = :role WHERE id = :id")
                .param("role", role.name())
                .param("id", id)
                .update());
        return before;
    }

    /** Newest first; userId null = every user. */
    List<AuditRow> auditTrail(UUID userId, OffsetDateTime since, int limit) {
        return jdbc.sql("""
                SELECT id, at, user_id, event, ip, detail FROM audit_events
                WHERE at >= :since AND (CAST(:user AS UUID) IS NULL OR user_id = :user)
                ORDER BY at DESC, id DESC LIMIT :limit
                """)
                .param("since", since)
                .param("user", userId)
                .param("limit", limit)
                .query(AuditRow.class)
                .list();
    }
}
