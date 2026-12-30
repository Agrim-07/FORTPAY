package dev.fortpay.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.support.MutableClock;

/**
 * Part 6 (ISSUE-010): rate limits kept in a real Redis (Testcontainers). Two RedisRateLimiters objects stand for two
 * app instances: they must count against the SAME buckets, and keep limiting from memory when Redis goes away.
 */
@Testcontainers
class RedisRateLimitersTest {

    private static final int REDIS_PORT = 6379;
    private static final Duration MINUTE = Duration.ofMinutes(1);

    @Container
    private static final GenericContainer<?> REDIS = new GenericContainer<>("redis:8.2-alpine")
            .withExposedPorts(REDIS_PORT)
            .waitingFor(Wait.forListeningPort());

    /** Production Redis has an AUTH token (ElastiCache, infra/terraform/aws/data.tf); this one plays that part. */
    @Container
    private static final GenericContainer<?> REDIS_WITH_AUTH = new GenericContainer<>("redis:8.2-alpine")
            .withCommand("redis-server", "--requirepass", "test-only-token")
            .withExposedPorts(REDIS_PORT)
            .waitingFor(Wait.forListeningPort());

    private final MutableClock clock = new MutableClock();
    private final AuditLog audit = mock(AuditLog.class);
    private RedisRateLimiters instanceA;
    private RedisRateLimiters instanceB;

    @BeforeEach
    void connect() {
        String url = "redis://" + REDIS.getHost() + ":" + REDIS.getMappedPort(REDIS_PORT);
        RedisRateLimiters.Connection redis = new RedisRateLimiters.Connection(url, "", Duration.ofMillis(300));
        instanceA = new RedisRateLimiters(redis, clock, audit);
        instanceB = new RedisRateLimiters(redis, clock, audit);
    }

    @AfterEach
    void disconnect() {
        instanceA.close();
        instanceB.close();
    }

    @Test
    void twoInstancesShareOneBucket() {
        String ip = "ip:" + UUID.randomUUID();
        RateLimiter onA = instanceA.create("auth", 3, MINUTE);
        RateLimiter onB = instanceB.create("auth", 3, MINUTE);

        assertThat(onA.tryConsume(ip)).isTrue();
        assertThat(onB.tryConsume(ip)).isTrue();
        assertThat(onA.tryConsume(ip)).isTrue();

        assertThat(onB.tryConsume(ip)).as("the 4th request, on the other instance").isFalse();
        assertThat(onA.isEmpty(ip)).isTrue();
    }

    @Test
    void limitsWithDifferentNamesNeverShareBuckets() {
        String user = "user:" + UUID.randomUUID();
        RateLimiter money = instanceA.create("money", 1, MINUTE);
        RateLimiter probes = instanceA.create("unknown-recipients", 1, MINUTE);

        assertThat(money.tryConsume(user)).isTrue();
        assertThat(probes.tryConsume(user)).isTrue();
    }

    @Test
    void aBiggerLimitTakesEffectAtOnceEvenWhileOldBucketsAreInRedis() {
        String ip = "ip:" + UUID.randomUUID();
        RateLimiter small = instanceA.create("auth", 1, MINUTE);
        assertThat(small.tryConsume(ip)).isTrue();
        assertThat(small.tryConsume(ip)).isFalse();

        RateLimiter raised = instanceB.create("auth", 5, MINUTE);   // the same limit after a config change

        assertThat(raised.tryConsume(ip)).isTrue();
    }

    @Test
    void whenRedisIsDownTheLimitStillHoldsPerInstanceAndTheOutageIsReportedOnce() {
        String ip = "ip:" + UUID.randomUUID();
        RateLimiter limiter = instanceA.create("auth", 2, MINUTE);
        REDIS.getDockerClient().pauseContainerCmd(REDIS.getContainerId()).exec();
        try {
            assertThat(limiter.tryConsume(ip)).isTrue();     // from this instance's memory
            assertThat(limiter.tryConsume(ip)).isTrue();
            assertThat(limiter.tryConsume(ip)).as("fail-safe, not fail-open").isFalse();
        } finally {
            REDIS.getDockerClient().unpauseContainerCmd(REDIS.getContainerId()).exec();
        }
        verify(audit, times(1)).signal(eq(AuditEvent.RATE_STORE_UNAVAILABLE), any(), any(), any());
    }

    @Test
    void afterTheCircuitWaitRedisIsUsedAgain() {
        String ip = "ip:" + UUID.randomUUID();
        RateLimiter onA = instanceA.create("auth", 1, MINUTE);
        RateLimiter onB = instanceB.create("auth", 1, MINUTE);
        REDIS.getDockerClient().pauseContainerCmd(REDIS.getContainerId()).exec();
        try {
            onA.tryConsume(ip);                              // opens A's circuit; the token came from A's memory
        } finally {
            REDIS.getDockerClient().unpauseContainerCmd(REDIS.getContainerId()).exec();
        }
        clock.advance(RedisCircuit.OPEN_FOR.plusSeconds(1));

        assertThat(onB.tryConsume(ip)).as("Redis's bucket was never touched").isTrue();
        assertThat(onA.tryConsume(ip)).as("A is back on Redis, where B just took the token").isFalse();
    }

    @Test
    void theAuthTokenIsSentAndAWrongOneStopsTheAppFromStarting() {
        String url = "redis://" + REDIS_WITH_AUTH.getHost() + ":" + REDIS_WITH_AUTH.getMappedPort(REDIS_PORT);

        try (RedisRateLimiters withToken = new RedisRateLimiters(
                new RedisRateLimiters.Connection(url, "test-only-token", Duration.ofMillis(300)), clock, audit)) {
            assertThat(withToken.create("auth", 1, MINUTE).tryConsume("ip:" + UUID.randomUUID())).isTrue();
        }
        assertThatThrownBy(() -> new RedisRateLimiters(
                new RedisRateLimiters.Connection(url, "wrong-token", Duration.ofMillis(300)), clock, audit))
                .as("a wrong token is a setup mistake: fail at startup, loudly, not quietly per request")
                .isInstanceOf(RuntimeException.class);
    }
}
