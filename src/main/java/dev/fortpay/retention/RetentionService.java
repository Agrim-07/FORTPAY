package dev.fortpay.retention;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;

/**
 * Part 8 (data minimisation, DPDP Act section 8(7); PCI DSS 3.2.1): deletes what FortPay no longer needs, by age.
 * What is NEVER deleted here: the ledger (journal_entries, postings: append-only by trigger, and money records must be
 * kept, PMLA), payment_intents (they reconcile with the gateway), users (closing an account wipes the person's data
 * but keeps the row the ledger points at: AccountClosureService).
 * Each rule is its own statement, so one table's failure can't undo another's clean-up. The audit rule also checks
 * the database's own clock against 400 days, so it never asks for a delete the V7 trigger would refuse.
 */
@Service
public class RetentionService {

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final List<RetentionRule> rules;

    public RetentionService(JdbcClient jdbc, AuditLog audit, Clock clock, FortPayProperties properties) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.rules = rules(properties.retention());
    }

    /** Runs every rule; returns how many rows each deleted, in order, and records the counts in the audit trail. */
    public Map<String, Integer> run() {
        OffsetDateTime now = Times.now(clock);
        Map<String, Integer> deleted = new LinkedHashMap<>();
        for (RetentionRule rule : rules) {
            deleted.put(rule.name(), jdbc.sql(rule.sql()).param("cutoff", now.minus(rule.keep())).update());
        }
        audit.record(AuditEvent.RETENTION_RUN, null, null, deleted.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining(" ")));
        return deleted;
    }

    private static List<RetentionRule> rules(FortPayProperties.Retention keep) {
        return List.of(
                new RetentionRule("otp_challenges", keep.loginChallenges(),
                        "DELETE FROM otp_challenges WHERE expires_at < :cutoff"),
                new RetentionRule("mfa_challenges", keep.loginChallenges(),
                        "DELETE FROM mfa_challenges WHERE expires_at < :cutoff"),
                new RetentionRule("refresh_tokens", keep.sessions(),
                        "DELETE FROM refresh_tokens WHERE expires_at < :cutoff OR revoked_at < :cutoff"),
                new RetentionRule("idempotency_keys", keep.idempotencyKeys(),
                        "DELETE FROM idempotency_keys WHERE created_at < :cutoff"),
                new RetentionRule("webhook_events", keep.webhookEvents(),
                        "DELETE FROM webhook_events WHERE received_at < :cutoff"),
                new RetentionRule("assistant_drafts", keep.assistantDrafts(),
                        "DELETE FROM assistant_drafts WHERE created_at < :cutoff"),
                new RetentionRule("known_devices", keep.knownDevices(),
                        "DELETE FROM known_devices WHERE last_seen < :cutoff"),
                new RetentionRule("audit_events", keep.auditLogs(),
                        "DELETE FROM audit_events WHERE at < :cutoff AND at < now() - INTERVAL '400 days'"));
    }
}
