package dev.fortpay.audit;

import java.time.Clock;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import dev.fortpay.common.CardNumbers;
import dev.fortpay.common.Times;

/**
 * Writes security-relevant events to the append-only audit_events table and to the log.
 * Fits in: every service calls record(...). It joins the caller's transaction if there is one, so a
 * "TRANSFER_SENT" row exists only if the transfer really committed. Failed logins are recorded from
 * AuthService, which deliberately runs outside a transaction, so those rows commit on their own.
 * (An earlier version used REQUIRES_NEW here; the concurrency stress test showed it needs TWO database
 * connections per request and can freeze the connection pool under load. See the decision log.)
 * The table has a trigger that rejects UPDATE/DELETE, so the trail can't be quietly edited.
 * Part 4 (Module 5, closes ISSUE-003): the log copy is now one JSON object per line (AuditLine), written to its own
 * file that Filebeat ships to Elasticsearch. A database superuser can still drop the trigger, but the copy that already
 * left the machine can't be edited from here. signal(...) writes the log line only, for events that strangers can
 * trigger in bulk (rejected tokens): a table row per forged token would let anyone flood the database (lesson of PT-06).
 * Part 5 (found in part 4's review): the JSON line used to be written at once, even inside a transaction that later
 * rolled back, so the SIEM could see a TRANSFER_SENT that never happened. Now, inside a transaction, the line is
 * written only after COMMIT (a TransactionSynchronization callback); outside one it is written straight away.
 */
@Service
public class AuditLog {

    private static final int MAX_DETAIL_LENGTH = 300;

    private final JdbcClient jdbc;
    private final AuditLine line;
    private final Clock clock;

    public AuditLog(JdbcClient jdbc, AuditLine line, Clock clock) {
        this.jdbc = jdbc;
        this.line = line;
        this.clock = clock;
    }

    @Transactional
    public void record(AuditEvent event, UUID userId, String ip, String detail) {
        String safeDetail = clean(detail);
        jdbc.sql("INSERT INTO audit_events (at, user_id, event, ip, detail) VALUES (:at, :userId, :event, :ip, :detail)")
                .param("at", Times.now(clock))
                .param("userId", userId)
                .param("event", event.name())
                .param("ip", ip)
                .param("detail", safeDetail)
                .update();
        afterCommit(() -> line.write(event, userId, ip, safeDetail));
    }

    /** Runs the action after the current transaction commits, or now if there is no transaction. */
    private static void afterCommit(Runnable action) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            action.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                action.run();
            }
        });
    }

    /** Part 4: log line only, no table row (see the class comment). Only for events marked logOnly(). */
    public void signal(AuditEvent event, UUID userId, String ip, String detail) {
        if (!event.logOnly()) {
            throw new IllegalArgumentException(event + " belongs in the audit table: use record()");
        }
        line.write(event, userId, ip, clean(detail));
    }

    /**
     * Cuts long text and removes line breaks, so nobody can forge extra fake lines in the log ("log injection").
     * Part 8: also masks anything that looks like a card number (PCI DSS 3.4.1: never show a full PAN), in case a
     * future detail string ever carries user text. Today no detail does; this is the second wall.
     */
    static String clean(String text) {
        if (text == null) {
            return null;
        }
        String oneLine = CardNumbers.mask(text.replaceAll("[\\r\\n]", "_"));
        return oneLine.length() <= MAX_DETAIL_LENGTH ? oneLine : oneLine.substring(0, MAX_DETAIL_LENGTH);
    }
}
