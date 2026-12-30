package dev.fortpay.ratelimit;

import java.util.function.Function;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.BucketProxy;
import io.github.bucket4j.distributed.proxy.ProxyManager;

/**
 * A RateLimiter whose buckets live in Redis, so every app instance counts against the same buckets (part 6,
 * ISSUE-010). Bucket4j stores each bucket as one Redis value and updates it with compare-and-swap: read the bucket,
 * take a token, write it back only if nobody else changed it meanwhile, otherwise retry. Two instances taking the
 * last token at the same moment can't both win.
 * When Redis can't be reached the limit keeps working from this instance's own memory (fallback) instead of letting
 * every request through or refusing every request. Why: failing OPEN would switch off brute-force protection exactly
 * when an attacker knocks Redis over; failing CLOSED would lock every customer out of login because of a cache. The
 * per-instance limit is weaker (ISSUE-010's old problem) but never zero. The circuit decides when to skip Redis.
 */
final class RedisRateLimiter implements RateLimiter {

    private final ProxyManager<String> buckets;
    private final String keyPrefix;
    private final BucketConfiguration configuration;
    private final LocalRateLimiter fallback;
    private final RedisCircuit circuit;

    RedisRateLimiter(ProxyManager<String> buckets, String keyPrefix, BucketConfiguration configuration,
            LocalRateLimiter fallback, RedisCircuit circuit) {
        this.buckets = buckets;
        this.keyPrefix = keyPrefix;
        this.configuration = configuration;
        this.fallback = fallback;
        this.circuit = circuit;
    }

    @Override
    public boolean tryConsume(String key) {
        return withRedis(bucket -> bucket.tryConsume(1), () -> fallback.tryConsume(key), key);
    }

    @Override
    public boolean isEmpty(String key) {
        return withRedis(bucket -> bucket.getAvailableTokens() <= 0, () -> fallback.isEmpty(key), key);
    }

    @Override
    public long secondsPerToken() {
        return fallback.secondsPerToken();   // same capacity and period, so the same answer
    }

    private boolean withRedis(Function<BucketProxy, Boolean> action, FallbackCall fallbackCall, String key) {
        if (circuit.isOpen()) {
            return fallbackCall.run();          // Redis failed a moment ago: don't wait for another timeout
        }
        try {
            boolean answer = action.apply(buckets.builder().build(keyPrefix + key, () -> configuration));
            circuit.recordSuccess();
            return answer;
        } catch (RuntimeException redisDown) {   // Lettuce timeouts and connection errors are RuntimeExceptions
            circuit.recordFailure(redisDown);
            return fallbackCall.run();
        }
    }

    @FunctionalInterface
    private interface FallbackCall {
        boolean run();
    }
}
