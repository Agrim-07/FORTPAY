package dev.fortpay.fraud;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Part 5: the read-only SQL behind TransferSignals, plus the known-devices table.
 * Fits in: only SignalCollector (reads) and TransferService (remember a device after a successful payment) use it.
 * Every query is one indexed lookup on the sender's own rows, so the fraud check costs a few milliseconds.
 */
@Repository
public class FraudQueries {

    /** How many recent transfers make "the usual amount". */
    private static final int MEDIAN_WINDOW = 20;
    /** Enough distinct login IPs to know a user's usual countries. */
    private static final int LOGIN_IPS = 50;

    record Activity(int transfersLastHour, long amountLast24hPaise) {
    }

    private final JdbcClient jdbc;

    public FraudQueries(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    long balanceOf(UUID userId) {
        return jdbc.sql("SELECT balance_paise FROM accounts WHERE user_id = :user").param("user", userId)
                .query(Long.class).optional().orElse(0L);
    }

    Activity activity(UUID senderId, OffsetDateTime hourAgo, OffsetDateTime dayAgo) {
        return jdbc.sql("""
                SELECT count(*) FILTER (WHERE created_at >= :hour) AS transfers_last_hour,
                       COALESCE(sum(amount_paise), 0) AS amount_last24h_paise
                FROM journal_entries
                WHERE kind = 'TRANSFER' AND initiated_by = :sender AND created_at >= :day
                """)
                .param("hour", hourAgo).param("day", dayAgo).param("sender", senderId)
                .query(Activity.class).single();
    }

    boolean hasPaidBefore(UUID senderId, UUID recipientId) {
        return jdbc.sql("""
                SELECT EXISTS (
                    SELECT 1 FROM journal_entries e
                    JOIN postings p ON p.entry_id = e.id AND p.delta_paise > 0
                    JOIN accounts a ON a.id = p.account_id
                    WHERE e.kind = 'TRANSFER' AND e.initiated_by = :sender AND a.user_id = :recipient)
                """)
                .param("sender", senderId).param("recipient", recipientId)
                .query(Boolean.class).single();
    }

    /** Median of the sender's last 20 transfer amounts; empty for a first transfer. */
    Optional<Double> medianAmount(UUID senderId) {
        return jdbc.sql("""
                SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY amount_paise)
                FROM (SELECT amount_paise FROM journal_entries
                      WHERE kind = 'TRANSFER' AND initiated_by = :sender
                      ORDER BY created_at DESC LIMIT :window) recent
                """)
                .param("sender", senderId).param("window", MEDIAN_WINDOW)
                .query(Double.class).optional();
    }

    OffsetDateTime registeredAt(UUID userId) {
        return jdbc.sql("SELECT created_at FROM users WHERE id = :user").param("user", userId)
                .query(OffsetDateTime.class).single();
    }

    /** IPs of the user's successful logins before a moment (from the audit trail). */
    List<String> loginIpsBefore(UUID userId, OffsetDateTime before) {
        return jdbc.sql("""
                SELECT DISTINCT ip FROM audit_events
                WHERE user_id = :user AND event = 'LOGIN_SUCCEEDED' AND at < :before AND ip IS NOT NULL
                LIMIT :max
                """)
                .param("user", userId).param("before", before).param("max", LOGIN_IPS)
                .query(String.class).list();
    }

    /** Part 5 (BlockHold): did the fraud check refuse one of this user's transfers since the given moment? */
    boolean blockedSince(UUID userId, OffsetDateTime since) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM audit_events
                               WHERE user_id = :user AND event = 'FRAUD_BLOCKED' AND at >= :since)
                """)
                .param("user", userId).param("since", since).query(Boolean.class).single();
    }

    boolean isKnownDevice(UUID userId, String deviceHash) {
        return jdbc.sql("SELECT EXISTS (SELECT 1 FROM known_devices WHERE user_id = :user AND device_hash = :hash)")
                .param("user", userId).param("hash", deviceHash).query(Boolean.class).single();
    }

    /** Insert or refresh (ON CONFLICT): a device becomes "known" only after a successful payment from it. */
    public void rememberDevice(UUID userId, String deviceHash, OffsetDateTime now) {
        jdbc.sql("""
                INSERT INTO known_devices (user_id, device_hash, first_seen, last_seen) VALUES (:user, :hash, :now, :now)
                ON CONFLICT (user_id, device_hash) DO UPDATE SET last_seen = :now
                """)
                .param("user", userId).param("hash", deviceHash).param("now", now).update();
    }
}
