package dev.fortpay.privacy;

import java.time.Clock;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.card.CardService;
import dev.fortpay.common.Times;
import dev.fortpay.wallet.WalletQueries;

/**
 * Part 8, DPDP Act 2023 section 11 (right to access): a customer's data as one JSON document, answered at once
 * (the DPDP Rules 2025 allow up to 90 days).
 */
@Service
public class DataExportService {

    static final String RETENTION_NOTE = "Payments (the ledger) are kept as long as the law requires (PMLA: at least"
            + " 5 years after the account closes) with your name and email wiped. Security logs are kept 400 days."
            + " Login codes, sessions and saved devices are deleted on a schedule (docs/compliance/DATA-INVENTORY.md).";

    private final PrivacyRepository privacy;
    private final WalletQueries wallet;
    private final CardService cards;
    private final AuditLog audit;
    private final Clock clock;

    public DataExportService(PrivacyRepository privacy, WalletQueries wallet, CardService cards, AuditLog audit,
            Clock clock) {
        this.privacy = privacy;
        this.wallet = wallet;
        this.cards = cards;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional   // not read-only: the DATA_EXPORTED audit row is written in the same transaction
    public DataExport export(UUID userId, String ip) {
        DataExport export = new DataExport(Times.now(clock), privacy.profile(userId), wallet.view(userId, 1).balancePaise(),
                wallet.fullHistory(userId), privacy.topUps(userId), cards.list(userId), privacy.drafts(userId),
                privacy.devices(userId), privacy.auditTrail(userId), RETENTION_NOTE);
        audit.record(AuditEvent.DATA_EXPORTED, userId, ip, "transactions=" + export.transactions().size());
        return export;
    }
}
