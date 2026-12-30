package dev.fortpay.privacy;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** The SQL behind the data export and account closure. Every statement is scoped to one user id. */
@Repository
public class PrivacyRepository {

    /** Where a closed account's email goes: ".invalid" is reserved (RFC 2606), so it can never be a real mailbox. */
    static final String CLOSED_EMAIL_DOMAIN = "@closed.fortpay.invalid";

    private static final List<String> DELETE_PERSONAL_ROWS = List.of(
            "DELETE FROM known_devices WHERE user_id = :id",
            "DELETE FROM assistant_drafts WHERE user_id = :id",
            "DELETE FROM idempotency_keys WHERE user_id = :id");

    private final JdbcClient jdbc;

    public PrivacyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    DataExport.Profile profile(UUID userId) {
        return jdbc.sql("""
                SELECT id, email, display_name, role, totp_enabled AS authenticator_on, created_at
                FROM users WHERE id = :id""")
                .param("id", userId)
                .query(DataExport.Profile.class)
                .single();
    }

    List<DataExport.TopUp> topUps(UUID userId) {
        return jdbc.sql("""
                SELECT id, provider, amount_paise, status, created_at FROM payment_intents
                WHERE user_id = :id ORDER BY created_at DESC""")
                .param("id", userId)
                .query(DataExport.TopUp.class)
                .list();
    }

    List<DataExport.Draft> drafts(UUID userId) {
        return jdbc.sql("""
                SELECT id, to_email, amount_paise, note, status, created_at FROM assistant_drafts
                WHERE user_id = :id ORDER BY created_at DESC""")
                .param("id", userId)
                .query(DataExport.Draft.class)
                .list();
    }

    List<DataExport.Device> devices(UUID userId) {
        return jdbc.sql("SELECT first_seen, last_seen FROM known_devices WHERE user_id = :id ORDER BY first_seen")
                .param("id", userId)
                .query(DataExport.Device.class)
                .list();
    }

    List<DataExport.AuditEntry> auditTrail(UUID userId) {
        return jdbc.sql("SELECT at, event, ip, detail FROM audit_events WHERE user_id = :id ORDER BY at DESC")
                .param("id", userId)
                .query(DataExport.AuditEntry.class)
                .list();
    }

    boolean hasOpenTopUps(UUID userId) {
        return jdbc.sql("SELECT EXISTS (SELECT 1 FROM payment_intents WHERE user_id = :id AND status = 'CREATED')")
                .param("id", userId)
                .query(Boolean.class)
                .single();
    }

    /**
     * Wipes the person from the users row and marks it closed. frozen_at makes every existing check (login, money,
     * AccountGuard) refuse the account with no new code; the row itself stays because the ledger points at it.
     * Returns false if the account was already closed (two clicks).
     */
    boolean anonymise(UUID userId, OffsetDateTime now) {
        return jdbc.sql("""
                UPDATE users SET email = :email, display_name = 'Closed account', totp_secret_enc = NULL,
                       totp_enabled = FALSE, totp_last_step = NULL, closed_at = :now,
                       frozen_at = COALESCE(frozen_at, :now), frozen_reason = 'closed by the customer'
                WHERE id = :id AND closed_at IS NULL""")
                .param("email", "closed-" + userId + CLOSED_EMAIL_DOMAIN)
                .param("now", now)
                .param("id", userId)
                .update() == 1;
    }

    /** What may go entirely once the account is closed (cards are also deleted, by SavedCardRepository). */
    int deletePersonalRows(UUID userId) {
        int deleted = 0;
        for (String sql : DELETE_PERSONAL_ROWS) {   // constant SQL only (FortPay's own Semgrep rule caught a "+" here)
            deleted += jdbc.sql(sql).param("id", userId).update();
        }
        return deleted;
    }
}
