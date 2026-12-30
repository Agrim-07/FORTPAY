package dev.fortpay.wallet;

import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.User;
import dev.fortpay.auth.UserRepository;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.EmailAddress;

/**
 * Finds who a transfer goes to, without letting anyone use the answer to map out FortPay's customers
 * (part 3, pentest finding PT-03).
 * Fits in: TransferService calls find() BEFORE its transaction, so the "probing blocked" audit row commits on its own
 * instead of being rolled back with the refused request.
 * Order: allowance first (an exhausted user learns nothing, not even about registered emails), then the lookup, then
 * a miss is counted, and the miss that uses up the allowance is audited once (Module 5 can alert on it).
 */
@Component
public class RecipientLookup {

    private final UserRepository users;
    private final RecipientProbeGuard probeGuard;
    private final AuditLog audit;

    public RecipientLookup(UserRepository users, RecipientProbeGuard probeGuard, AuditLog audit) {
        this.users = users;
        this.probeGuard = probeGuard;
        this.audit = audit;
    }

    public User find(UUID senderId, String toEmail, String ip) {
        probeGuard.ensureAllowed(senderId);
        User recipient = users.findByEmail(EmailAddress.normalize(toEmail)).orElseThrow(() -> unknownRecipient(senderId, ip));
        if (recipient.id().equals(senderId)) {
            throw ApiException.badRequest("self_transfer", "You can't send money to yourself");
        }
        return recipient;
    }

    private ApiException unknownRecipient(UUID senderId, String ip) {
        if (probeGuard.recordMiss(senderId)) {
            audit.record(AuditEvent.RECIPIENT_PROBING_BLOCKED, senderId, ip, "unknown-recipient allowance used up");
        }
        return ApiException.notFound("recipient_not_found", "No FortPay user with that email");
    }
}
