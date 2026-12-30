package dev.fortpay.assistant.tools;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

import org.springframework.stereotype.Service;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.Times;
import dev.fortpay.wallet.TransferContext;
import dev.fortpay.wallet.TransferService;
import dev.fortpay.wallet.WalletDtos.TransferReceipt;
import dev.fortpay.wallet.WalletDtos.TransferRequest;

/**
 * The customer's side of a draft: list, confirm, cancel. Confirming runs the SAME TransferService.send as the
 * "send money" button (limits, fraud check, step-up, idempotency), so a draft gets no shortcut past any check.
 */
@Service
public class DraftService {

    private static final String KEY_PREFIX = "draft-";

    private final DraftRepository drafts;
    private final TransferService transfers;
    private final AuditLog audit;
    private final Clock clock;

    public DraftService(DraftRepository drafts, TransferService transfers, AuditLog audit, Clock clock) {
        this.drafts = drafts;
        this.transfers = transfers;
        this.audit = audit;
        this.clock = clock;
    }

    public List<Draft> pending(UUID userId) {
        return drafts.pending(userId, Times.now(clock));
    }

    /**
     * The idempotency key is derived from the draft (never from the client), so two confirms of the same draft at the
     * same moment are one transfer: the second waits for, replays or is refused by the first (IdempotencyService).
     */
    public TransferReceipt confirm(UUID userId, UUID draftId, TransferContext context) {
        Draft draft = drafts.findPending(userId, draftId, Times.now(clock))
                .orElseThrow(() -> ApiException.notFound("draft_not_found", "No pending draft with that id"));
        TransferReceipt receipt = transfers.send(userId,
                new TransferRequest(draft.toEmail(), draft.amountPaise(), draft.note()), KEY_PREFIX + draftId, context).body();
        if (drafts.markConfirmed(userId, draftId, receipt.transferId())) {
            audit.record(AuditEvent.ASSISTANT_DRAFT_CONFIRMED, userId, context.ip(),
                    "draft=" + draftId + " transfer=" + receipt.transferId());
        }
        return receipt;
    }

    public void cancel(UUID userId, UUID draftId) {
        if (!drafts.cancel(userId, draftId)) {
            throw ApiException.notFound("draft_not_found", "No pending draft with that id");
        }
    }
}
