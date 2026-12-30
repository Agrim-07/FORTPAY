package dev.fortpay.ratelimit;

/**
 * One rate limit: a set of token buckets, one per key (an IP address, a user id...), all with the same
 * "capacity requests per refill period". Callers don't know where the buckets live.
 * Part 6: before this interface there was one class (RateBuckets) that kept the buckets in the JVM's memory. With two
 * app instances behind a load balancer, each kept its own buckets, so an attacker got twice the login guesses
 * (ISSUE-010). Now the buckets can live in memory (one instance, tests) or in Redis (shared by every instance), and
 * nothing that USES a limit had to change (Dependency Inversion: the interceptor depends on this, not on Redis).
 */
public interface RateLimiter {

    /** Takes one token for this key; false when the bucket is empty. */
    boolean tryConsume(String key);

    /** True when this key has no tokens left, without taking one. */
    boolean isEmpty(String key);

    /** Seconds until the next token drips back in (for the Retry-After header). */
    long secondsPerToken();
}
