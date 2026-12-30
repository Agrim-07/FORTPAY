package dev.fortpay.ratelimit;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;

/**
 * A small circuit breaker for the Redis rate-limit store (part 6). One shared by every limit of this instance.
 * Closed (normal): every check goes to Redis. A failure opens it for OPEN_FOR: checks go straight to the local
 * fallback, so a dead Redis costs one timeout every few seconds instead of one per request. After that the next check
 * tries Redis again ("half open"); a success closes the circuit.
 * Each time it opens, one RATE_STORE_UNAVAILABLE line goes to the audit log, which the SIEM alerts on
 * (siem/rules/fortpay_rate_store_down.yml): limits are per instance until Redis is back.
 */
final class RedisCircuit {

    static final Duration OPEN_FOR = Duration.ofSeconds(10);
    private static final Logger LOG = LoggerFactory.getLogger(RedisCircuit.class);
    /** Which app instance is talking: Docker and Kubernetes put the container's name in HOSTNAME. */
    private static final String INSTANCE = System.getenv().getOrDefault("HOSTNAME", "local");

    private final Clock clock;
    private final AuditLog audit;
    private final AtomicReference<Instant> openUntil = new AtomicReference<>(Instant.MIN);

    RedisCircuit(Clock clock, AuditLog audit) {
        this.clock = clock;
        this.audit = audit;
    }

    boolean isOpen() {
        return clock.instant().isBefore(openUntil.get());
    }

    void recordSuccess() {
        openUntil.set(Instant.MIN);
    }

    void recordFailure(RuntimeException cause) {
        Instant now = clock.instant();
        Instant previous = openUntil.getAndSet(now.plus(OPEN_FOR));
        if (!now.isBefore(previous)) {   // it was closed (or half open): this failure opened it, report once
            LOG.warn("Redis rate-limit store unavailable, using per-instance limits for {}s: {}",
                    OPEN_FOR.toSeconds(), cause.toString());
            audit.signal(AuditEvent.RATE_STORE_UNAVAILABLE, null, null, "store=redis fallback=local instance=" + INSTANCE);
        }
    }
}
