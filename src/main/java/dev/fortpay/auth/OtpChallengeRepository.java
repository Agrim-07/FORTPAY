package dev.fortpay.auth;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * SQL for the otp_challenges table (one row per emailed code).
 * Fits in: only OtpService uses it.
 */
@Repository
public class OtpChallengeRepository {

    /** The newest still-usable code for an email, as stored. */
    record Challenge(UUID id, String codeHmac, int attempts) {
    }

    private final JdbcClient jdbc;

    public OtpChallengeRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    void insert(String email, String codeHmac, OffsetDateTime now, OffsetDateTime expiresAt) {
        jdbc.sql("""
                INSERT INTO otp_challenges (id, email, code_hmac, expires_at, created_at)
                VALUES (:id, :email, :hmac, :expires, :now)
                """)
                .param("id", UUID.randomUUID())
                .param("email", email)
                .param("hmac", codeHmac)
                .param("expires", expiresAt)
                .param("now", now)
                .update();
    }

    int countCreatedSince(String email, OffsetDateTime since) {
        return jdbc.sql("SELECT COUNT(*) FROM otp_challenges WHERE email = :email AND created_at > :since")
                .param("email", email)
                .param("since", since)
                .query(Integer.class)
                .single();
    }

    /** FOR UPDATE locks the row until our transaction ends, so two parallel guesses can't both use attempt #5. */
    Optional<Challenge> lockLatestOpen(String email, OffsetDateTime now) {
        return jdbc.sql("""
                SELECT id, code_hmac, attempts FROM otp_challenges
                WHERE email = :email AND consumed_at IS NULL AND expires_at > :now
                ORDER BY created_at DESC LIMIT 1
                FOR UPDATE
                """)
                .param("email", email)
                .param("now", now)
                .query(Challenge.class)
                .optional();
    }

    void addAttempt(UUID id) {
        jdbc.sql("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = :id").param("id", id).update();
    }

    void markConsumed(UUID id, OffsetDateTime now) {
        jdbc.sql("UPDATE otp_challenges SET consumed_at = :now WHERE id = :id").param("now", now).param("id", id).update();
    }
}
