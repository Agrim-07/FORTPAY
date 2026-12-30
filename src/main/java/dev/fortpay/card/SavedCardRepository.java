package dev.fortpay.card;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import dev.fortpay.auth.SecretCipher;
import dev.fortpay.payment.gateway.Provider;

/**
 * saved_cards (V7). Every query names the owner (user_id), so one customer's card id is useless to another (no IDOR).
 * The token is encrypted with AES-GCM and the card's own id as associated data: a token copied to another row
 * doesn't decrypt there.
 */
@Repository
public class SavedCardRepository {

    private static final String COLUMNS = "id, brand, last4, exp_month, exp_year, created_at";

    private final JdbcClient jdbc;
    private final SecretCipher cipher;

    public SavedCardRepository(JdbcClient jdbc, SecretCipher cipher) {
        this.jdbc = jdbc;
        this.cipher = cipher;
    }

    public SavedCard insert(UUID userId, Provider provider, String token, CardDetails card, OffsetDateTime now) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO saved_cards (id, user_id, provider, token_enc, brand, last4, exp_month, exp_year, created_at)
                VALUES (:id, :userId, :provider, :token, :brand, :last4, :expMonth, :expYear, :now)""")
                .param("id", id)
                .param("userId", userId)
                .param("provider", provider.name())
                .param("token", cipher.encrypt(token, associatedData(id)))
                .param("brand", card.brand())
                .param("last4", card.last4())
                .param("expMonth", card.expMonth())
                .param("expYear", card.expYear())
                .param("now", now)
                .update();
        return new SavedCard(id, card.brand(), card.last4(), card.expMonth(), card.expYear(), now);
    }

    public List<SavedCard> listFor(UUID userId) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM saved_cards WHERE user_id = :userId ORDER BY created_at")
                .param("userId", userId)
                .query(SavedCard.class)
                .list();
    }

    /** The decrypted gateway token, only for the card's owner and only for the gateway that issued it. */
    public Optional<String> tokenFor(UUID userId, UUID cardId, Provider provider) {
        return jdbc.sql("SELECT token_enc FROM saved_cards WHERE id = :id AND user_id = :userId AND provider = :provider")
                .param("id", cardId)
                .param("userId", userId)
                .param("provider", provider.name())
                .query(String.class)
                .optional()
                .map(stored -> cipher.decrypt(stored, associatedData(cardId)));
    }

    public boolean delete(UUID userId, UUID cardId) {
        return jdbc.sql("DELETE FROM saved_cards WHERE id = :id AND user_id = :userId")
                .param("id", cardId)
                .param("userId", userId)
                .update() == 1;
    }

    public int deleteAllOf(UUID userId) {
        return jdbc.sql("DELETE FROM saved_cards WHERE user_id = :userId").param("userId", userId).update();
    }

    private static String associatedData(UUID cardId) {
        return "saved-card:" + cardId;
    }
}
