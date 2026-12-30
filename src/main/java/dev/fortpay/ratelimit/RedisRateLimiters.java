package dev.fortpay.ratelimit;

import java.time.Clock;
import java.time.Duration;

import dev.fortpay.audit.AuditLog;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.ExpirationAfterWriteStrategy;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.github.bucket4j.redis.lettuce.Bucket4jLettuce;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.codec.RedisCodec;
import io.lettuce.core.codec.StringCodec;

/**
 * Part 6: the Redis choice (fortpay.rate-store.kind=redis). Opens ONE connection to Redis (Lettuce connections are
 * thread-safe and shared) and makes a RedisRateLimiter per limit, all sharing one RedisCircuit.
 * Keys: "fortpay:rl:<limit name>:<capacity>per<seconds>s:<key>", e.g. fortpay:rl:auth:20per60s:ip:203.0.113.7.
 * The limit's size is part of the key because Redis keeps a bucket's settings with the bucket: found in the part-6
 * edge test, raising the login limit from 20 to 1000 changed nothing while the old 20-request bucket was still in
 * Redis. With the size in the key, a new limit starts with new buckets at once, and the old ones expire.
 * Redis deletes a bucket by itself once it would be full again (expiration based on refill time), so idle keys don't
 * pile up.
 * Spring calls close() at shutdown (AutoCloseable beans are closed automatically).
 */
public final class RedisRateLimiters implements RateLimiters, AutoCloseable {

    private static final String KEY_PREFIX = "fortpay:rl:";
    private static final Duration KEEP_AFTER_FULL = Duration.ofSeconds(10);

    private final RedisClient client;
    private final StatefulRedisConnection<String, byte[]> connection;
    private final ProxyManager<String> buckets;
    private final RedisCircuit circuit;

    /** Where Redis is: url (redis:// or rediss:// for TLS), password (AUTH token, empty = none), command timeout. */
    public record Connection(String url, String password, Duration timeout) {
    }

    public RedisRateLimiters(Connection redis, Clock clock, AuditLog audit) {
        Duration timeout = redis.timeout();
        RedisURI uri = RedisURI.create(redis.url());
        uri.setTimeout(timeout);                       // every Redis command gives up after this
        if (redis.password() != null && !redis.password().isBlank()) {
            uri.setAuthentication(redis.password().toCharArray());
        }
        this.client = RedisClient.create(uri);
        this.connection = client.connect(RedisCodec.of(StringCodec.UTF8, ByteArrayCodec.INSTANCE));
        this.buckets = Bucket4jLettuce.casBasedBuilder(connection)
                .expirationAfterWrite(ExpirationAfterWriteStrategy.basedOnTimeForRefillingBucketUpToMax(KEEP_AFTER_FULL))
                .requestTimeout(timeout)
                .build();
        this.circuit = new RedisCircuit(clock, audit);
    }

    @Override
    public RateLimiter create(String name, int capacity, Duration refillPeriod) {
        BucketConfiguration configuration = BucketConfiguration.builder()
                .addLimit(LocalRateLimiter.bandwidth(capacity, refillPeriod))
                .build();
        String keyPrefix = KEY_PREFIX + name + ":" + capacity + "per" + refillPeriod.toSeconds() + "s:";
        return new RedisRateLimiter(buckets, keyPrefix, configuration,
                new LocalRateLimiter(capacity, refillPeriod), circuit);
    }

    @Override
    public void close() {
        connection.close();
        client.shutdown();
    }
}
