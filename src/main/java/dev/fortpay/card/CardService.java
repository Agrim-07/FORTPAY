package dev.fortpay.card;

import java.time.Clock;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.Times;

/**
 * Part 8: saving, listing and removing gateway card tokens. The token is checked for its SHAPE before the gateway is
 * asked about it, so nothing that isn't a token (a card number, a script, a 10 KB string) is ever sent onwards.
 */
@Service
public class CardService {

    /** Stripe PaymentMethod ids: "pm_" then letters, digits and underscores (the test ones are like pm_card_visa). */
    private static final Pattern TOKEN_SHAPE = Pattern.compile("pm_[A-Za-z0-9_]{3,100}");
    private static final int MAX_CARDS = 5;              // per customer: enough for real use, too few to farm tokens

    private final CardTokens tokens;
    private final SavedCardRepository cards;
    private final AuditLog audit;
    private final Clock clock;

    public CardService(CardTokens tokens, SavedCardRepository cards, AuditLog audit, Clock clock) {
        this.tokens = tokens;
        this.cards = cards;
        this.audit = audit;
        this.clock = clock;
    }

    public SavedCard save(UUID userId, String token, String ip) {
        if (token == null || !TOKEN_SHAPE.matcher(token).matches()) {
            throw ApiException.badRequest("card_token_invalid", "Send the gateway's card token (pm_...), not card details");
        }
        if (cards.listFor(userId).size() >= MAX_CARDS) {
            throw ApiException.conflict("too_many_cards", "Remove a saved card before adding another");
        }
        CardDetails details = tokens.describe(token);
        SavedCard saved = cards.insert(userId, tokens.provider(), token, details, Times.now(clock));
        audit.record(AuditEvent.CARD_SAVED, userId, ip, "card=" + saved.id() + " brand=" + details.brand()
                + " last4=" + details.last4());
        return saved;
    }

    public List<SavedCard> list(UUID userId) {
        return cards.listFor(userId);
    }

    public void remove(UUID userId, UUID cardId, String ip) {
        if (!cards.delete(userId, cardId)) {
            throw ApiException.notFound("card_not_found", "No saved card of yours has that id");
        }
        audit.record(AuditEvent.CARD_REMOVED, userId, ip, "card=" + cardId);
    }

    /** For a top-up with a saved card: the token, or 404 when it isn't this customer's card at this gateway. */
    public String tokenFor(UUID userId, UUID cardId) {
        return cards.tokenFor(userId, cardId, tokens.provider())
                .orElseThrow(() -> ApiException.notFound("card_not_found", "No saved card of yours has that id"));
    }
}
