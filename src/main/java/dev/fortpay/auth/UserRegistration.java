package dev.fortpay.auth;

import java.time.Clock;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.Times;
import dev.fortpay.ledger.LedgerRepository;

/**
 * Creates a user and their empty wallet together: one transaction, so there's never a user without a
 * wallet (or a wallet without a user). Does nothing if the email is already registered.
 */
@Service
public class UserRegistration {

    private final UserRepository users;
    private final LedgerRepository ledger;
    private final AuditLog audit;
    private final Clock clock;

    public UserRegistration(UserRepository users, LedgerRepository ledger, AuditLog audit, Clock clock) {
        this.users = users;
        this.ledger = ledger;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public void registerIfNew(String email, String displayName, String ip) {
        if (users.findByEmail(email).isPresent()) {
            return;
        }
        User user = users.insert(email, displayName);
        ledger.createWallet(user.id(), Times.now(clock));
        audit.record(AuditEvent.USER_REGISTERED, user.id(), ip, null);
    }
}
