package dev.fortpay.retention;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import dev.fortpay.support.IntegrationTest;

/** Part 8: old records go, recent ones and the ledger stay, and the database guards the audit trail itself. */
class RetentionTest extends IntegrationTest {

    @Autowired
    private RetentionService retention;
    @Autowired
    private JdbcClient jdbc;

    @Test
    void oldRowsAreDeletedRecentOnesKept() {
        String marker = "retention-test-" + UUID.randomUUID();
        insertAudit(marker + "-old", "now() - INTERVAL '401 days'");
        insertAudit(marker + "-recent", "now() - INTERVAL '399 days'");
        OffsetDateTime now = clock.instant().atOffset(java.time.ZoneOffset.UTC);
        insertOtp(marker + "-old@test.dev", now.minusDays(2));
        insertOtp(marker + "-new@test.dev", now.plusMinutes(5));

        Map<String, Integer> deleted = retention.run();

        assertThat(deleted).containsKeys("otp_challenges", "refresh_tokens", "audit_events");
        assertThat(count("SELECT count(*) FROM audit_events WHERE detail = :d", marker + "-old")).isZero();
        assertThat(count("SELECT count(*) FROM audit_events WHERE detail = :d", marker + "-recent")).isOne();
        assertThat(count("SELECT count(*) FROM otp_challenges WHERE email = :d", marker + "-old@test.dev")).isZero();
        assertThat(count("SELECT count(*) FROM otp_challenges WHERE email = :d", marker + "-new@test.dev")).isOne();
        assertThat(count("SELECT count(*) FROM audit_events WHERE event = :d", "RETENTION_RUN")).isPositive();
    }

    @Test
    void theDatabaseRefusesToDeleteOrEditRecentAuditRows() {
        String marker = "retention-guard-" + UUID.randomUUID();
        insertAudit(marker, "now() - INTERVAL '10 days'");

        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_events WHERE detail = :d").param("d", marker).update())
                .hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_events SET detail = 'x' WHERE detail = :d").param("d", marker).update())
                .hasMessageContaining("append-only");
    }

    @Test
    void aRetentionShorterThan400DaysForAuditLogsIsRefusedAtStart() {
        assertThatThrownBy(() -> new dev.fortpay.config.FortPayProperties.Retention("-", java.time.Duration.ofDays(1),
                java.time.Duration.ofDays(1), java.time.Duration.ofDays(1), java.time.Duration.ofDays(1),
                java.time.Duration.ofDays(1), java.time.Duration.ofDays(1), java.time.Duration.ofDays(30)))
                .hasMessageContaining("400 days");
    }

    private void insertAudit(String detail, String atExpression) {
        // nosemgrep: fortpay-sql-built-from-variables - atExpression is always a constant from this test, never user input
        jdbc.sql("INSERT INTO audit_events (at, event, detail) VALUES (" + atExpression + ", 'TEST_ROW', :d)")
                .param("d", detail).update();
    }

    private void insertOtp(String email, OffsetDateTime expiresAt) {
        jdbc.sql("""
                INSERT INTO otp_challenges (id, email, code_hmac, expires_at, created_at)
                VALUES (:id, :email, 'x', :expires, :expires)""")
                .param("id", UUID.randomUUID()).param("email", email).param("expires", expiresAt).update();
    }

    private long count(String sql, String value) {
        return jdbc.sql(sql).param("d", value).query(Long.class).single();
    }
}
