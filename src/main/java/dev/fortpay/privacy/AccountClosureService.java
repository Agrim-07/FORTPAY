package dev.fortpay.privacy;

import java.time.Clock;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.TokenService;
import dev.fortpay.card.SavedCardRepository;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.Times;

/**
 * Part 8, DPDP Act 2023 section 12 (right to erasure): closes the customer's account. Personal data goes (name,
 * email, authenticator, cards, devices, drafts, sessions); the ledger stays, because the law requires money
 * records to be kept (PMLA) and the other customer's side of each payment must still add up. One transaction:
 * either everything is wiped or nothing is.
 */
@Service
public class AccountClosureService {

    private final ClosureChecks checks;
    private final PrivacyRepository privacy;
    private final SavedCardRepository savedCards;
    private final TokenService tokens;
    private final AuditLog audit;
    private final Clock clock;

    public AccountClosureService(ClosureChecks checks, PrivacyRepository privacy, SavedCardRepository savedCards,
            TokenService tokens, AuditLog audit, Clock clock) {
        this.checks = checks;
        this.privacy = privacy;
        this.savedCards = savedCards;
        this.tokens = tokens;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public void close(UUID userId, String confirmEmail, String authenticatorCode, String ip) {
        checks.requireAllowed(userId, confirmEmail, authenticatorCode);
        if (!privacy.anonymise(userId, Times.now(clock))) {
            throw ApiException.notFound("user_not_found", "User not found");
        }
        int sessions = tokens.revokeAllSessionsOf(userId);
        int cards = savedCards.deleteAllOf(userId);
        int rows = privacy.deletePersonalRows(userId);
        audit.record(AuditEvent.ACCOUNT_CLOSED, userId, ip, "sessions=" + sessions + " cards=" + cards + " rows=" + rows);
    }
}
