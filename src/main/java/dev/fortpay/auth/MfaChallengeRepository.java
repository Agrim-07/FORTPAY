package dev.fortpay.auth;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * SQL for mfa_challenges: the short-lived "you passed step 1, now send your authenticator code" tickets.
 * Only a SHA-256 hash of each ticket is stored.
 */
@Repository
public class MfaChallengeRepository {

    record OpenChallenge(UUID id, UUID userId, int attempts) {
    }

    private final JdbcClient jdbc;

    public MfaChallengeRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    void insert(UUID userId, String tokenHash, OffsetDateTime expiresAt) {
        jdbc.sql("INSERT INTO mfa_challenges (id, user_id, token_hash, expires_at) VALUES (:id, :user, :hash, :expires)")
                .param("id", UUID.randomUUID())
                .param("user", userId)
                .param("hash", tokenHash)
                .param("expires", expiresAt)
                .update();
    }

    Optional<OpenChallenge> lockOpen(String tokenHash, OffsetDateTime now) {
        return jdbc.sql("""
                SELECT id, user_id, attempts FROM mfa_challenges
                WHERE token_hash = :hash AND consumed_at IS NULL AND expires_at > :now
                FOR UPDATE
                """)
                .param("hash", tokenHash)
                .param("now", now)
                .query(OpenChallenge.class)
                .optional();
    }

    void addAttempt(UUID id) {
        jdbc.sql("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = :id").param("id", id).update();
    }

    void markConsumed(UUID id, OffsetDateTime now) {
        jdbc.sql("UPDATE mfa_challenges SET consumed_at = :now WHERE id = :id").param("now", now).param("id", id).update();
    }
}
