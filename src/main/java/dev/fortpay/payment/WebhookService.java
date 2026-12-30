package dev.fortpay.payment;

import java.time.Clock;
import java.time.OffsetDateTime;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.Times;
import dev.fortpay.ledger.EntryKind;
import dev.fortpay.ledger.EntryRequest;
import dev.fortpay.ledger.LedgerRepository;
import dev.fortpay.ledger.LedgerService;
import dev.fortpay.ledger.PostedEntry;
import dev.fortpay.payment.PaymentIntentRepository.PaymentIntent;
import dev.fortpay.payment.PaymentIntentRepository.Status;
import dev.fortpay.payment.gateway.OrderRequest;

/**
 * Applies a verified gateway event, exactly once.
 * Gateways deliver "at least once": the same event can arrive twice, or two events for one order can race.
 * Defences, all inside one transaction:
 * 1. event id stored with a PRIMARY KEY (ON CONFLICT DO NOTHING) -> a repeat is a no-op;
 * 2. the intent row is locked FOR UPDATE and must still be CREATED -> one capture per order;
 * 3. the amount and currency must equal what WE recorded at intent time -> a tampered/buggy amount is never
 *    credited.
 * Part 2: events and intents are matched by (gateway, order id), so an event from one gateway can never settle
 * an intent opened at another; event ids are unique per gateway.
 * Then the ledger moves money from the gateway clearing account to the user's wallet.
 */
@Service
public class WebhookService {

    private final JdbcClient jdbc;
    private final PaymentIntentRepository intents;
    private final LedgerRepository ledgerAccounts;
    private final LedgerService ledger;
    private final AuditLog audit;
    private final Clock clock;

    public WebhookService(JdbcClient jdbc, PaymentIntentRepository intents, LedgerRepository ledgerAccounts,
            LedgerService ledger, AuditLog audit, Clock clock) {
        this.jdbc = jdbc;
        this.intents = intents;
        this.ledgerAccounts = ledgerAccounts;
        this.ledger = ledger;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public WebhookOutcome apply(GatewayEvent event) {
        OffsetDateTime now = Times.now(clock);
        if (!rememberEvent(event, now)) {
            return WebhookOutcome.DUPLICATE;
        }
        return switch (event.type()) {
            case CAPTURED -> intents.lockByOrderId(event.provider(), event.orderId())
                    .map(intent -> capture(intent, event, now))
                    .orElse(WebhookOutcome.UNKNOWN_ORDER);
            case FAILED -> intents.lockByOrderId(event.provider(), event.orderId())
                    .map(intent -> fail(intent, now))
                    .orElse(WebhookOutcome.UNKNOWN_ORDER);
            case OTHER -> WebhookOutcome.IGNORED_TYPE;
        };
    }

    private boolean rememberEvent(GatewayEvent event, OffsetDateTime now) {
        return jdbc.sql("""
                INSERT INTO webhook_events (provider, event_id, event_type, received_at)
                VALUES (:provider, :id, :type, :now)
                ON CONFLICT (provider, event_id) DO NOTHING
                """)
                .param("provider", event.provider().name())
                .param("id", event.id())
                .param("type", event.type().name())
                .param("now", now)
                .update() == 1;
    }

    private WebhookOutcome capture(PaymentIntent intent, GatewayEvent event, OffsetDateTime now) {
        if (intent.status() != Status.CREATED) {
            return WebhookOutcome.ALREADY_FINAL;
        }
        if (event.amountPaise() != intent.amountPaise() || !OrderRequest.CURRENCY.equals(event.currency())) {
            intents.markFailed(intent.id(), now);
            audit.record(AuditEvent.TOPUP_REJECTED, intent.userId(), null, "order=" + intent.gatewayOrderId()
                    + " expected=" + intent.amountPaise() + " got=" + event.amountPaise() + " " + event.currency());
            return WebhookOutcome.AMOUNT_MISMATCH;
        }
        PostedEntry posted = ledger.post(new EntryRequest(EntryKind.TOPUP, LedgerRepository.GATEWAY_CLEARING_ACCOUNT,
                ledgerAccounts.walletIdOf(intent.userId()).orElseThrow(), intent.amountPaise(), intent.userId(), null,
                "Top-up " + intent.gatewayOrderId()));
        intents.markCaptured(intent.id(), posted.entryId(), now);
        audit.record(AuditEvent.TOPUP_CAPTURED, intent.userId(), null, "order=" + intent.gatewayOrderId());
        return WebhookOutcome.CREDITED;
    }

    private WebhookOutcome fail(PaymentIntent intent, OffsetDateTime now) {
        if (intent.status() != Status.CREATED) {
            return WebhookOutcome.ALREADY_FINAL;
        }
        intents.markFailed(intent.id(), now);
        return WebhookOutcome.MARKED_FAILED;
    }
}
