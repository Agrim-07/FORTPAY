package dev.fortpay.ratelimit;

import java.time.Duration;

/** Part 6: the in-memory choice (fortpay.rate-store.kind=memory, the default): every limit gets a LocalRateLimiter. */
public final class LocalRateLimiters implements RateLimiters {

    @Override
    public RateLimiter create(String name, int capacity, Duration refillPeriod) {
        return new LocalRateLimiter(capacity, refillPeriod);
    }
}
