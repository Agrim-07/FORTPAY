package dev.fortpay.wallet;

import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.AccountGuard;
import dev.fortpay.common.ApiException;
import dev.fortpay.ledger.EntryKind;
import dev.fortpay.ledger.EntryRequest;
import dev.fortpay.ledger.LedgerService;
import dev.fortpay.ledger.PostedEntry;
import dev.fortpay.wallet.IdempotencyService.Outcome;
import dev.fortpay.wallet.WalletDtos.RefundReceipt;
import dev.fortpay.wallet.WalletDtos.RefundRequest;

/**
 * Lets the RECEIVER of a transfer send some or all of it back (like a merchant refunding a customer).
 * Rules: only the receiver may refund (anyone else gets 404, so ids can't be probed); refunds in total
 * can never exceed the original amount. The original transfer row is locked FOR UPDATE first, so two
 * refunds sent at the same moment are checked one after the other (no "refund more than paid" race).
 * A refund is a NEW journal entry pointing at the transfer; the original is never edited (append-only).
 */
@Service
public class RefundService {

    private record OriginalTransfer(UUID id, long amountPaise, UUID senderId, UUID receiverId) {
    }

    private final JdbcClient jdbc;
    private final WalletQueries wallets;
    private final LedgerService ledger;
    private final IdempotencyService idempotency;
    private final AuditLog audit;
    private final AccountGuard accounts;
    private final TransactionTemplate transaction;

    public RefundService(JdbcClient jdbc, WalletQueries wallets, LedgerService ledger, IdempotencyService idempotency,
            AuditLog audit, AccountGuard accounts, TransactionTemplate transaction) {
        this.jdbc = jdbc;
        this.accounts = accounts;
        this.transaction = transaction;
        this.wallets = wallets;
        this.ledger = ledger;
        this.idempotency = idempotency;
        this.audit = audit;
    }

    /** Part 4: the frozen-account check runs first, outside the transaction, so its audit row survives the refusal. */
    public Outcome<RefundReceipt> refund(UUID callerId, UUID transferId, RefundRequest request, String idempotencyKey,
            String ip) {
        accounts.requireActive(callerId, ip);
        RefundCommand command = new RefundCommand(transferId, request.amountPaise(), request.note());
        return transaction.execute(status -> idempotency.run(callerId, idempotencyKey, command, RefundReceipt.class,
                () -> execute(callerId, command, ip)));
    }

    /** What we hash for idempotency: the transfer id is part of the request, not just the body. */
    record RefundCommand(UUID transferId, long amountPaise, String note) {
    }

    private RefundReceipt execute(UUID callerId, RefundCommand command, String ip) {
        OriginalTransfer original = lockTransfer(command.transferId())
                .filter(transfer -> transfer.receiverId().equals(callerId))
                .orElseThrow(() -> ApiException.notFound("transfer_not_found", "No transfer you received has that id"));
        long remaining = original.amountPaise() - alreadyRefunded(original.id());
        if (command.amountPaise() > remaining) {
            throw ApiException.unprocessable("refund_exceeds_remaining", "Only " + remaining + " paise can still be refunded");
        }
        PostedEntry posted = ledger.post(new EntryRequest(EntryKind.REFUND, wallets.walletOf(callerId),
                wallets.walletOf(original.senderId()), command.amountPaise(), callerId, original.id(), command.note()));
        audit.record(AuditEvent.REFUND_SENT, callerId, ip, "entry=" + posted.entryId() + " transfer=" + original.id());
        return new RefundReceipt(posted.entryId(), original.id(), command.amountPaise(),
                remaining - command.amountPaise(), posted.fromBalanceAfter(), posted.createdAt());
    }

    private Optional<OriginalTransfer> lockTransfer(UUID transferId) {
        return jdbc.sql("""
                SELECT e.id, e.amount_paise, e.initiated_by AS sender_id, ra.user_id AS receiver_id
                FROM journal_entries e
                JOIN postings rp ON rp.entry_id = e.id AND rp.delta_paise > 0
                JOIN accounts ra ON ra.id = rp.account_id
                WHERE e.id = :id AND e.kind = 'TRANSFER'
                FOR UPDATE OF e
                """)
                .param("id", transferId)
                .query(OriginalTransfer.class)
                .optional();
    }

    private long alreadyRefunded(UUID transferId) {
        return jdbc.sql("""
                SELECT COALESCE(SUM(amount_paise), 0) FROM journal_entries
                WHERE related_entry_id = :id AND kind = 'REFUND'
                """)
                .param("id", transferId)
                .query(Long.class)
                .single();
    }
}
