package dev.fortpay.assistant.tools;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** SQL for assistant_drafts (V6). Every query names the owner, so one customer can never touch another's draft. */
@Repository
public class DraftRepository {

    private static final String COLUMNS =
            "id, user_id, to_email, amount_paise, note, status, created_at, expires_at";

    private final JdbcClient jdbc;

    public DraftRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Draft insert(UUID userId, String toEmail, long amountPaise, String note, OffsetDateTime now,
            OffsetDateTime expiresAt) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO assistant_drafts (id, user_id, to_email, amount_paise, note, created_at, expires_at)
                VALUES (:id, :userId, :toEmail, :amount, :note, :now, :expiresAt)""")
                .param("id", id).param("userId", userId).param("toEmail", toEmail).param("amount", amountPaise)
                .param("note", note).param("now", now).param("expiresAt", expiresAt)
                .update();
        return new Draft(id, userId, toEmail, amountPaise, note, "PENDING", now, expiresAt);
    }

    /** A draft of this user that can still be confirmed. */
    public Optional<Draft> findPending(UUID userId, UUID draftId, OffsetDateTime now) {
        return jdbc.sql("SELECT " + COLUMNS + """
                 FROM assistant_drafts
                WHERE id = :id AND user_id = :userId AND status = 'PENDING' AND expires_at > :now""")
                .param("id", draftId).param("userId", userId).param("now", now)
                .query(Draft.class).optional();
    }

    public List<Draft> pending(UUID userId, OffsetDateTime now) {
        return jdbc.sql("SELECT " + COLUMNS + """
                 FROM assistant_drafts
                WHERE user_id = :userId AND status = 'PENDING' AND expires_at > :now
                ORDER BY created_at DESC""")
                .param("userId", userId).param("now", now)
                .query(Draft.class).list();
    }

    /** PENDING -> CONFIRMED, only once: false if someone (another click, another device) got there first. */
    public boolean markConfirmed(UUID userId, UUID draftId, UUID transferId) {
        return jdbc.sql("""
                UPDATE assistant_drafts SET status = 'CONFIRMED', confirmed_transfer_id = :transferId
                 WHERE id = :id AND user_id = :userId AND status = 'PENDING'""")
                .param("transferId", transferId).param("id", draftId).param("userId", userId)
                .update() == 1;
    }

    public boolean cancel(UUID userId, UUID draftId) {
        return jdbc.sql("""
                UPDATE assistant_drafts SET status = 'CANCELLED'
                 WHERE id = :id AND user_id = :userId AND status = 'PENDING'""")
                .param("id", draftId).param("userId", userId)
                .update() == 1;
    }
}
