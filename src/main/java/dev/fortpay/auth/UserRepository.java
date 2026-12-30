package dev.fortpay.auth;

import java.time.Clock;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import dev.fortpay.common.Times;

/**
 * All SQL for the users table, and nothing else (Single Responsibility).
 * Fits in: services call these methods; nobody else writes SQL for users.
 * Security (Module 2): every value goes in through :named parameters, which the database driver
 * sends separately from the SQL text, so SQL injection is impossible here. We never build SQL with "+".
 */
@Repository
public class UserRepository {

    private static final String SELECT_USER =
            "SELECT id, email, display_name, totp_enabled, role, frozen_at IS NOT NULL AS frozen FROM users ";

    private final JdbcClient jdbc;
    private final Clock clock;

    public UserRepository(JdbcClient jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    public User insert(String email, String displayName) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO users (id, email, display_name, created_at) VALUES (:id, :email, :name, :now)")
                .param("id", id)
                .param("email", email)
                .param("name", displayName)
                .param("now", Times.now(clock))
                .update();
        return new User(id, email, displayName, false, Role.CUSTOMER, false);
    }

    /** Part 8: a closed account is nobody's any more: it can't log in or receive money, even by its anonymised email. */
    public Optional<User> findByEmail(String email) {
        return jdbc.sql(SELECT_USER + "WHERE email = :email AND closed_at IS NULL").param("email", email)
                .query(User.class).optional();
    }

    public Optional<User> findById(UUID id) {
        return jdbc.sql(SELECT_USER + "WHERE id = :id").param("id", id).query(User.class).optional();
    }

    public void storeTotpSecret(UUID userId, String encryptedSecret) {
        jdbc.sql("UPDATE users SET totp_secret_enc = :secret, totp_enabled = FALSE, totp_last_step = NULL WHERE id = :id")
                .param("secret", encryptedSecret)
                .param("id", userId)
                .update();
    }

    public Optional<String> findEncryptedTotpSecret(UUID userId) {
        return jdbc.sql("SELECT totp_secret_enc FROM users WHERE id = :id AND totp_secret_enc IS NOT NULL")
                .param("id", userId)
                .query(String.class)
                .optional();
    }

    public void enableTotp(UUID userId) {
        // part 5: remember WHEN, so fraud step-up can refuse authenticators enrolled minutes ago
        jdbc.sql("UPDATE users SET totp_enabled = TRUE, totp_enabled_at = :now WHERE id = :id")
                .param("now", Times.now(clock))
                .param("id", userId)
                .update();
    }

    /**
     * Marks a TOTP time-step as used, but only if it is newer than the last used one.
     * Doing the check and the write in ONE UPDATE makes it atomic: two requests racing with the same
     * code can't both succeed, so a stolen/observed code can't be replayed inside its 30-second window.
     *
     * @return true if this step was claimed now, false if it (or a later one) was already used
     */
    public boolean claimTotpStep(UUID userId, long step) {
        int changed = jdbc.sql("""
                UPDATE users SET totp_last_step = :step
                WHERE id = :id AND (totp_last_step IS NULL OR totp_last_step < :step)
                """)
                .param("step", step)
                .param("id", userId)
                .update();
        return changed == 1;
    }
}
