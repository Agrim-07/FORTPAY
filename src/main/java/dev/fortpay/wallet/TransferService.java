package dev.fortpay.wallet;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.User;
import dev.fortpay.fraud.KnownDevices;
import dev.fortpay.ledger.EntryKind;
import dev.fortpay.ledger.EntryRequest;
import dev.fortpay.ledger.LedgerService;
import dev.fortpay.ledger.PostedEntry;
import dev.fortpay.wallet.IdempotencyService.Outcome;
import dev.fortpay.wallet.WalletDtos.TransferReceipt;
import dev.fortpay.wallet.WalletDtos.TransferRequest;

/**
 * Sends money from the logged-in user's wallet to another user's wallet, by email.
 * Fits in: WalletController -> TransferService -> (IdempotencyService + LedgerService) in ONE transaction:
 * the idempotency record and the money movement commit together or not at all.
 * Race conditions (double spend): LedgerService locks both wallets before checking the balance,
 * so two parallel transfers can't both spend the same rupee.
 * Part 3 (pentest finding PT-03): the checks that need no lock (amount limit, finding the recipient through
 * RecipientLookup, which limits unknown recipients) now run BEFORE the transaction, the same order of work TopUpService
 * uses. A refused request then never holds a database connection inside a transaction.
 * Part 4: those checks moved to TransferAdmission, which also refuses frozen accounts (playbook PB-01).
 * Part 5: a retry of a transfer that already succeeded gets its stored answer FIRST, before any check, so the fraud
 * screen doesn't count it again or ask for a second authenticator code. After a successful transfer the device is
 * remembered (KnownDevices), in the same transaction as the money.
 */
@Service
public class TransferService {

    private final TransferAdmission admission;
    private final WalletQueries wallets;
    private final LedgerService ledger;
    private final IdempotencyService idempotency;
    private final TransactionTemplate transaction;
    private final AuditLog audit;
    private final KnownDevices devices;

    public TransferService(TransferAdmission admission, WalletQueries wallets, LedgerService ledger,
            IdempotencyService idempotency, TransactionTemplate transaction, AuditLog audit, KnownDevices devices) {
        this.devices = devices;
        this.admission = admission;
        this.wallets = wallets;
        this.ledger = ledger;
        this.idempotency = idempotency;
        this.transaction = transaction;
        this.audit = audit;
    }

    public Outcome<TransferReceipt> send(UUID senderId, TransferRequest request, String idempotencyKey,
            TransferContext context) {
        Optional<Outcome<TransferReceipt>> finished = idempotency.findFinished(senderId, idempotencyKey, request,
                TransferReceipt.class);
        if (finished.isPresent()) {
            return finished.get();
        }
        TransferAdmission.Admitted admitted = admission.admit(senderId, request, context);
        return transaction.execute(status -> idempotency.run(senderId, idempotencyKey, request, TransferReceipt.class, () -> {
            TransferReceipt receipt = move(senderId, admitted.recipient(), request, context.ip());
            devices.remember(admitted.attempt());
            return receipt;
        }));
    }

    private TransferReceipt move(UUID senderId, User recipient, TransferRequest request, String ip) {
        PostedEntry posted = ledger.post(new EntryRequest(EntryKind.TRANSFER, wallets.walletOf(senderId),
                wallets.walletOf(recipient.id()), request.amountPaise(), senderId, null, request.note()));
        audit.record(AuditEvent.TRANSFER_SENT, senderId, ip, "entry=" + posted.entryId() + " amount=" + request.amountPaise());
        return new TransferReceipt(posted.entryId(), recipient.email(), request.amountPaise(), posted.fromBalanceAfter(),
                posted.createdAt());
    }
}
