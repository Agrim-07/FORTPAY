package dev.fortpay.wallet;

import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.auth.AccountGuard;
import dev.fortpay.auth.User;
import dev.fortpay.common.ApiException;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudScreen;
import dev.fortpay.fraud.TransferAttempt;
import dev.fortpay.wallet.WalletDtos.TransferRequest;

/**
 * Part 4: every check a transfer must pass BEFORE its database transaction, in one place.
 * Fits in: TransferService calls admit(...) first. Order: the sender's account isn't frozen (AccountGuard), the amount
 * is under the single-transfer cap, and the recipient exists (RecipientLookup, which also limits "no such recipient"
 * answers, pentest finding PT-03). Splitting these out of TransferService keeps that class about moving money only
 * (Single Responsibility) and gives later checks (part 5's fraud screening) an obvious home.
 * Part 5: the last check is the fraud screen (FraudScreen): allow, ask for an authenticator code, or block.
 */
@Component
public class TransferAdmission {

    private final AccountGuard accounts;
    private final RecipientLookup recipients;
    private final FraudScreen fraud;
    private final long maxTransferPaise;

    public TransferAdmission(AccountGuard accounts, RecipientLookup recipients, FraudScreen fraud,
            FortPayProperties properties) {
        this.accounts = accounts;
        this.recipients = recipients;
        this.fraud = fraud;
        this.maxTransferPaise = properties.limits().maxTransferPaise();
    }

    /** Who is paid and from where, once every check passed (otherwise an ApiException with the reason). */
    public record Admitted(User recipient, TransferAttempt attempt) {
    }

    public Admitted admit(UUID senderId, TransferRequest request, TransferContext context) {
        accounts.requireActive(senderId, context.ip());
        if (request.amountPaise() > maxTransferPaise) {
            throw ApiException.unprocessable("amount_over_limit",
                    "Single transfers are limited to " + maxTransferPaise + " paise");
        }
        User recipient = recipients.find(senderId, request.toEmail(), context.ip());
        TransferAttempt attempt = new TransferAttempt(senderId, recipient.id(), request.amountPaise(), context.deviceId(),
                context.ip());
        fraud.screen(attempt, context.stepUpCode());
        return new Admitted(recipient, attempt);
    }
}
