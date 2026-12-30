package dev.fortpay.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.EmailAddress;

/**
 * Delivers a login code once the code is safely stored, on a background thread.
 * Why not just send inside OtpService.issue()? Three reasons:
 * 1. AFTER_COMMIT: if the database transaction fails, no email goes out for a code that doesn't exist.
 * 2. @Async: talking to a mail server takes 100s of ms (or times out). Doing it on the request thread would hold
 *    the HTTP request, and inside the transaction it would also hold a database connection.
 * 3. Anti-enumeration: "send code" answers the same whether or not the email has an account. If only real
 *    accounts waited for SMTP, the response TIME would reveal who has an account. Off the request thread,
 *    both answers take the same time.
 * A failed delivery is logged (without the code) and audited; the user can simply ask for a new code.
 */
@Component
public class OtpDelivery {

    private static final Logger log = LoggerFactory.getLogger(OtpDelivery.class);

    private final OtpSender sender;
    private final AuditLog audit;

    public OtpDelivery(OtpSender sender, AuditLog audit) {
        this.sender = sender;
        this.audit = audit;
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void deliver(OtpIssued issued) {
        try {
            sender.send(issued.email(), issued.code());
        } catch (RuntimeException e) {   // any delivery failure: record it, never let it reach the user or the log with the code
            log.warn("Login code delivery to {} failed: {}", EmailAddress.mask(issued.email()), e.getClass().getSimpleName());
            audit.record(AuditEvent.LOGIN_OTP_DELIVERY_FAILED, null, null, "to=" + EmailAddress.mask(issued.email()));
        }
    }
}
