package dev.fortpay.auth;

import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;

/**
 * Part 4 (playbook PB-01): stops a frozen account from moving money, even with a token that is still valid.
 * Fits in: TransferService, RefundService and TopUpService call requireActive(...) first, before any transaction, so
 * the refusal and its MONEY_BLOCKED_FROZEN audit row commit even though the request fails.
 * Freezing also ends every session (OpsService), so in practice the token already fails; this check is the second
 * wall for the gap between "token checked" and "money moved" (defence in depth). It is a check-then-act: a freeze
 * that lands in the few milliseconds between this check and the ledger write lets that one transfer through. That is
 * accepted: it can't be repeated, because the session is gone by the next request.
 */
@Component
public class AccountGuard {

    private final JdbcClient jdbc;
    private final AuditLog audit;

    public AccountGuard(JdbcClient jdbc, AuditLog audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    public void requireActive(UUID userId, String ip) {
        boolean frozen = jdbc.sql("SELECT frozen_at IS NOT NULL FROM users WHERE id = :id")
                .param("id", userId)
                .query(Boolean.class)
                .optional()
                .orElse(false);
        if (frozen) {
            audit.record(AuditEvent.MONEY_BLOCKED_FROZEN, userId, ip, null);
            throw ApiException.forbidden("account_frozen", "This account is on hold. Please contact FortPay support");
        }
    }
}
