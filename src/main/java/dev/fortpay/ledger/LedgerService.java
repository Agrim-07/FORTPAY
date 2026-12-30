package dev.fortpay.ledger;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.Times;

/**
 * The ONLY code that moves money. Double-entry bookkeeping:
 * every movement is one journal entry with two postings that add up to zero
 * (-amount on the payer's account, +amount on the receiver's). Money is never created or destroyed,
 * so the sum of all balances is always 0, and any bug shows up as a non-zero sum.
 * Fits in: TransferService, RefundService and WebhookService call post(). MANDATORY propagation means
 * "the caller must already be in a transaction": the posting always commits or rolls back together with
 * the caller's other work (idempotency record, payment status...).
 * Defence in depth: the database also checks "balanced entry" (deferred trigger) and
 * "wallet >= 0" (CHECK constraint), in case this code ever has a bug.
 */
@Service
public class LedgerService {

    private final LedgerRepository ledger;
    private final Clock clock;

    public LedgerService(LedgerRepository ledger, Clock clock) {
        this.ledger = ledger;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public PostedEntry post(EntryRequest request) {
        Map<UUID, LedgerRepository.LockedAccount> locked = lock(request.fromAccountId(), request.toAccountId());
        LedgerRepository.LockedAccount from = locked.get(request.fromAccountId());
        LedgerRepository.LockedAccount to = locked.get(request.toAccountId());

        long fromAfter = from.balancePaise() - request.amountPaise();
        if (fromAfter < 0 && !from.kind().mayGoNegative()) {
            throw new InsufficientFundsException();
        }

        OffsetDateTime now = Times.now(clock);
        UUID entryId = UUID.randomUUID();
        ledger.insertEntry(entryId, request, now);
        ledger.insertPosting(entryId, from.id(), -request.amountPaise(), now);
        ledger.insertPosting(entryId, to.id(), request.amountPaise(), now);
        ledger.addToBalance(from.id(), -request.amountPaise());
        ledger.addToBalance(to.id(), request.amountPaise());
        return new PostedEntry(entryId, now, fromAfter, to.balancePaise() + request.amountPaise());
    }

    private Map<UUID, LedgerRepository.LockedAccount> lock(UUID first, UUID second) {
        List<LedgerRepository.LockedAccount> rows = ledger.lockInIdOrder(List.of(first, second));
        if (rows.size() != 2) {
            throw new IllegalStateException("Ledger account missing: " + first + " or " + second);
        }
        return rows.stream().collect(Collectors.toMap(LedgerRepository.LockedAccount::id, Function.identity()));
    }
}
