package dev.fortpay.ratelimit;

import java.time.Duration;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;

/**
 * A RateLimiter whose buckets live in this JVM's memory (part 3's RateBuckets, renamed in part 6). Used by tests, by
 * a single instance, and as RedisRateLimiter's fallback when Redis can't be reached. Part 3 pulled it out of the old
 * AuthRateLimitFilter because several limits need it (login and webhooks per IP, money requests per user, the
 * unknown-recipient guard): one implementation, no copies.
 * Token bucket: each key starts with a full bucket; every request takes one token; tokens drip back evenly over the
 * period (greedy refill = smooth, no burst at minute edges). Empty bucket = refuse.
 * Caffeine caps how many keys we remember, so an attacker with millions of IPs can't fill our memory. A key idle for
 * a whole period would be full again anyway, so it is safe to forget it then.
 * Limit: the buckets live in this one JVM. With several app instances use RedisRateLimiters (part 6, ISSUE-010).
 */
public final class LocalRateLimiter implements RateLimiter {

    private static final int MAX_TRACKED_KEYS = 100_000;

    private final Cache<String, Bucket> buckets;
    private final int capacity;
    private final Duration refillPeriod;

    public LocalRateLimiter(int capacity, Duration refillPeriod) {
        this.capacity = capacity;
        this.refillPeriod = refillPeriod;
        this.buckets = Caffeine.newBuilder()
                .maximumSize(MAX_TRACKED_KEYS)
                .expireAfterAccess(refillPeriod)
                .build();
    }

    @Override
    public boolean tryConsume(String key) {
        return bucketOf(key).tryConsume(1);
    }

    @Override
    public boolean isEmpty(String key) {
        return bucketOf(key).getAvailableTokens() <= 0;
    }

    @Override
    public long secondsPerToken() {
        return Math.max(1, refillPeriod.toSeconds() / capacity);
    }

    private Bucket bucketOf(String key) {
        return buckets.get(key, ignored -> Bucket.builder().addLimit(bandwidth(capacity, refillPeriod)).build());
    }

    /** The one limit shape every FortPay bucket uses; RedisRateLimiter builds its remote buckets from it too. */
    static Bandwidth bandwidth(int capacity, Duration refillPeriod) {
        return Bandwidth.builder().capacity(capacity).refillGreedy(capacity, refillPeriod).build();
    }
}
