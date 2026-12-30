package dev.fortpay.ratelimit;

import java.time.Duration;

/**
 * Makes RateLimiters (Factory pattern). Each limit has a name ("auth", "money"...) so that limits with the same keys
 * never share buckets: in Redis the name becomes part of the key ("fortpay:rl:auth:20per60s:ip:203.0.113.7").
 * RateLimitConfig picks the implementation from fortpay.rate-store.kind: LocalRateLimiters or RedisRateLimiters.
 */
public interface RateLimiters {

    RateLimiter create(String name, int capacity, Duration refillPeriod);
}
