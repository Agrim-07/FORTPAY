package dev.fortpay.auth;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** SQL for refresh_tokens. Rows are looked up by the SHA-256 of the token, never by the token itself. */
@Repository
public class RefreshTokenRepository {

    record StoredToken(UUID id, UUID userId, UUID familyId, OffsetDateTime expiresAt, OffsetDateTime usedAt,
            OffsetDateTime revokedAt, boolean mfa) {
    }

    private final JdbcClient jdbc;

    public RefreshTokenRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    void insert(UUID userId, UUID familyId, boolean mfa, String tokenHash, OffsetDateTime now, OffsetDateTime expiresAt) {
        jdbc.sql("""
                INSERT INTO refresh_tokens (id, user_id, family_id, mfa, token_hash, expires_at, created_at)
                VALUES (:id, :user, :family, :mfa, :hash, :expires, :now)
                """)
                .param("id", UUID.randomUUID())
                .param("user", userId)
                .param("family", familyId)
                .param("mfa", mfa)
                .param("hash", tokenHash)
                .param("expires", expiresAt)
                .param("now", now)
                .update();
    }

    Optional<StoredToken> lockByHash(String tokenHash) {
        return jdbc.sql("""
                SELECT id, user_id, family_id, expires_at, used_at, revoked_at, mfa
                FROM refresh_tokens WHERE token_hash = :hash FOR UPDATE
                """)
                .param("hash", tokenHash)
                .query(StoredToken.class)
                .optional();
    }

    void markUsed(UUID id, OffsetDateTime now) {
        jdbc.sql("UPDATE refresh_tokens SET used_at = :now WHERE id = :id").param("now", now).param("id", id).update();
    }

    void revokeFamily(UUID familyId, OffsetDateTime now) {
        jdbc.sql("UPDATE refresh_tokens SET revoked_at = :now WHERE family_id = :family AND revoked_at IS NULL")
                .param("now", now)
                .param("family", familyId)
                .update();
    }

    /**
     * Part 4 (playbook PB-01, "end every session"): revokes every live family of one user at once.
     *
     * @return how many refresh tokens were revoked (0 = the user had no open session)
     */
    int revokeAllOf(UUID userId, OffsetDateTime now) {
        return jdbc.sql("UPDATE refresh_tokens SET revoked_at = :now WHERE user_id = :user AND revoked_at IS NULL")
                .param("now", now)
                .param("user", userId)
                .update();
    }

    /**
     * Part 3 (PT-02): true once the session (token family) was ended by logout or by reuse detection. revokeFamily()
     * stamps every row of the family, so one revoked row is enough. Uses the family_id index: one small lookup.
     */
    boolean isFamilyRevoked(UUID familyId) {
        return jdbc.sql("SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE family_id = :family AND revoked_at IS NOT NULL)")
                .param("family", familyId)
                .query(Boolean.class)
                .single();
    }
}
