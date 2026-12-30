package dev.fortpay.payment;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import dev.fortpay.payment.gateway.Provider;

/**
 * SQL for payment_intents: one row per "add money" attempt, waiting for the gateway's webhook.
 * Part 2: each intent records which gateway (provider) holds its order; order ids are unique per gateway.
 */
@Repository
public class PaymentIntentRepository {

    public enum Status { CREATED, CAPTURED, FAILED }

    public record PaymentIntent(UUID id, UUID userId, Provider provider, String gatewayOrderId, long amountPaise,
            Status status, OffsetDateTime createdAt) {
    }

    /** What to store for a new intent; the id is chosen by TopUpService so the gateway order can carry it. */
    record NewIntent(UUID id, UUID userId, Provider provider, String gatewayOrderId, long amountPaise) {
    }

    private static final String SELECT_INTENT =
            "SELECT id, user_id, provider, gateway_order_id, amount_paise, status, created_at FROM payment_intents ";

    private final JdbcClient jdbc;

    public PaymentIntentRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    PaymentIntent insert(NewIntent intent, OffsetDateTime now) {
        jdbc.sql("""
                INSERT INTO payment_intents (id, user_id, provider, gateway_order_id, amount_paise, status, created_at,
                                             updated_at)
                VALUES (:id, :user, :provider, :order, :amount, 'CREATED', :now, :now)
                """)
                .param("id", intent.id())
                .param("user", intent.userId())
                .param("provider", intent.provider().name())
                .param("order", intent.gatewayOrderId())
                .param("amount", intent.amountPaise())
                .param("now", now)
                .update();
        return new PaymentIntent(intent.id(), intent.userId(), intent.provider(), intent.gatewayOrderId(),
                intent.amountPaise(), Status.CREATED, now);
    }

    /** Scoped by user id: asking for someone else's top-up id finds nothing (IDOR protection). */
    Optional<PaymentIntent> findForUser(UUID id, UUID userId) {
        return jdbc.sql(SELECT_INTENT + "WHERE id = :id AND user_id = :user")
                .param("id", id).param("user", userId)
                .query(PaymentIntent.class).optional();
    }

    /** Part 3 (PT-04): how many of this user's top-ups are still unpaid, counting those created since the given time. */
    int countOpenSince(UUID userId, OffsetDateTime since) {
        return jdbc.sql("""
                SELECT COUNT(*) FROM payment_intents
                WHERE user_id = :user AND status = 'CREATED' AND created_at > :since
                """)
                .param("user", userId).param("since", since)
                .query(Integer.class).single();
    }

    Optional<PaymentIntent> lockByOrderId(Provider provider, String gatewayOrderId) {
        return jdbc.sql(SELECT_INTENT + "WHERE provider = :provider AND gateway_order_id = :order FOR UPDATE")
                .param("provider", provider.name())
                .param("order", gatewayOrderId)
                .query(PaymentIntent.class).optional();
    }

    void markCaptured(UUID id, UUID entryId, OffsetDateTime now) {
        jdbc.sql("UPDATE payment_intents SET status = 'CAPTURED', entry_id = :entry, updated_at = :now WHERE id = :id")
                .param("entry", entryId).param("now", now).param("id", id).update();
    }

    void markFailed(UUID id, OffsetDateTime now) {
        jdbc.sql("UPDATE payment_intents SET status = 'FAILED', updated_at = :now WHERE id = :id")
                .param("now", now).param("id", id).update();
    }
}
