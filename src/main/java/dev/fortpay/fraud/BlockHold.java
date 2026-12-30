package dev.fortpay.fraud;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.common.Times;

/**
 * Part 5: after the fraud check refuses a transfer, every transfer by that user for the next 24 hours needs a step-up
 * code, however small or normal it looks.
 * Why (found by fraud-model/e2e.py, the replay of tabletop TT-01): the Rs 1,500 theft was refused, and the attacker
 * immediately sent Rs 500 and then Rs 100, which looked harmless on their own and went through. A refusal is strong
 * evidence that the session is not the owner's; the hold turns it into a wall the attacker can't walk around by
 * splitting the amount, while the real owner (who has an authenticator) can still pay with one code.
 */
@Component
public class BlockHold {

    static final Duration HOLD = Duration.ofHours(24);

    private final FraudQueries queries;
    private final Clock clock;

    public BlockHold(FraudQueries queries, Clock clock) {
        this.queries = queries;
        this.clock = clock;
    }

    /** Raises ALLOW to CHALLENGE while the sender has a recent refusal; stricter verdicts are left as they are. */
    public FraudDecision apply(UUID senderId, FraudDecision decision) {
        if (decision.verdict() != Verdict.ALLOW || !queries.blockedSince(senderId, Times.now(clock).minus(HOLD))) {
            return decision;
        }
        List<String> reasons = new ArrayList<>(decision.reasons());
        reasons.add("recent_block");
        return new FraudDecision(Verdict.CHALLENGE, reasons, decision.score());
    }
}
