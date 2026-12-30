package dev.fortpay.payment;

import java.time.Clock;
import java.time.Duration;
import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.AccountGuard;
import dev.fortpay.card.CardService;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.TopUpService.TopUpRequest;

/**
 * Part 4: every check a new top-up must pass before FortPay calls the gateway, in one place (moved out of
 * TopUpService, which now only opens the order and stores the intent).
 * Order: the account isn't frozen (AccountGuard, playbook PB-01), the amount is under the cap, and the user has fewer
 * than fortpay.limits.max-open-top-ups unpaid top-ups from the last 24 hours (part 3, pentest finding PT-04). The cap
 * is checked before the gateway call; two requests racing past it can open one extra order, which is harmless (a soft
 * cap, not a money rule).
 */
@Component
public class TopUpAdmission {

    /** How far back "open" (unpaid) top-ups count towards the cap. */
    static final Duration OPEN_TOP_UP_WINDOW = Duration.ofHours(24);

    private final AccountGuard accounts;
    private final PaymentIntentRepository intents;
    private final AuditLog audit;
    private final FortPayProperties.Limits limits;
    private final CardService cards;
    private final Clock clock;

    public TopUpAdmission(AccountGuard accounts, PaymentIntentRepository intents, AuditLog audit,
            FortPayProperties properties, CardService cards, Clock clock) {
        this.accounts = accounts;
        this.intents = intents;
        this.audit = audit;
        this.limits = properties.limits();
        this.cards = cards;
        this.clock = clock;
    }

    /**
     * Part 8: the gateway token of the saved card this top-up asks for, or null for the gateway's checkout page.
     * A card id is admitted only if it is the customer's own card at the active gateway (404 otherwise).
     */
    public String cardToken(UUID userId, TopUpRequest request) {
        return request.cardId() == null ? null : cards.tokenFor(userId, request.cardId());
    }

    /** Checks that need no database lock, run before anything else (a refusal costs nothing). */
    public void checkRequest(UUID userId, TopUpRequest request, String ip) {
        accounts.requireActive(userId, ip);
        long max = limits.maxTopUpPaise();
        if (request.amountPaise() > max) {
            throw ApiException.unprocessable("amount_over_limit", "Top-ups are limited to " + max + " paise");
        }
    }

    /** The open top-ups cap: checked after the idempotency replay check, so a retry of a finished request still works. */
    public void checkOpenTopUps(UUID userId, String ip) {
        int max = limits.maxOpenTopUps();
        if (intents.countOpenSince(userId, Times.now(clock).minus(OPEN_TOP_UP_WINDOW)) >= max) {
            audit.record(AuditEvent.TOPUP_OPEN_LIMIT_REACHED, userId, ip, "max=" + max);
            throw ApiException.tooManyRequests("too_many_open_topups",
                    "You already have " + max + " unpaid top-ups. Finish or wait for one before starting another");
        }
    }
}
