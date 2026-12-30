package dev.fortpay.wallet;

import java.time.Duration;
import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.common.ApiException;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.ratelimit.RateLimiter;
import dev.fortpay.ratelimit.RateLimiters;

/**
 * Stops "send money" being used to test which emails have FortPay accounts (part 3, pentest finding PT-03,
 * closes ISSUE-004).
 * The attack: with an EMPTY wallet, "send Rs 1 to x@y.com" answers insufficient_funds if x@y.com has an account and
 * recipient_not_found if not. No money moves, so it is a free, unlimited "is this person a customer?" test.
 * The fix keeps the helpful error for honest typos but allows only a few unknown recipients per user per hour. Once a
 * user runs out, EVERY transfer they try is refused with 429 until the allowance drips back, so the two answers can
 * no longer be compared (blocking only the unknown ones would still leak the known ones).
 * Fits in: TransferService calls ensureAllowed() before looking the recipient up, and recordMiss() after a miss.
 */
@Component
public class RecipientProbeGuard {

    private final RateLimiter misses;

    public RecipientProbeGuard(FortPayProperties properties, RateLimiters limiters) {
        this.misses = limiters.create("unknown-recipients", properties.limits().unknownRecipientsPerHour(),
                Duration.ofHours(1));
    }

    /** Throws 429 if this user has used up their unknown-recipient allowance. */
    public void ensureAllowed(UUID senderId) {
        if (misses.isEmpty(senderId.toString())) {
            throw ApiException.tooManyRequests("too_many_unknown_recipients",
                    "Too many unknown recipients recently. Check the email and try again later");
        }
    }

    /** Counts one unknown recipient. @return true if that was the LAST one allowed (the moment to alert) */
    public boolean recordMiss(UUID senderId) {
        String key = senderId.toString();
        return misses.tryConsume(key) && misses.isEmpty(key);
    }
}
