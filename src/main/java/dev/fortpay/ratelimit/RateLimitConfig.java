package dev.fortpay.ratelimit;

import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.fortpay.audit.AuditLog;
import dev.fortpay.config.FortPayProperties;

/**
 * Part 6: picks where rate-limit buckets live, from fortpay.rate-store (application.yml):
 * memory (default; one instance, tests) or redis (several instances share one set of buckets, ISSUE-010).
 */
@Configuration
public class RateLimitConfig {

    @Bean
    public RateLimiters rateLimiters(FortPayProperties properties, Clock clock, AuditLog audit) {
        FortPayProperties.RateStore store = properties.rateStore();
        if (store.kind() == FortPayProperties.RateStore.Kind.MEMORY) {
            return new LocalRateLimiters();
        }
        if (store.redisUrl() == null || store.redisUrl().isBlank()) {
            throw new IllegalStateException("fortpay.rate-store.kind=redis needs fortpay.rate-store.redis-url");
        }
        return new RedisRateLimiters(new RedisRateLimiters.Connection(store.redisUrl(), store.redisPassword(),
                store.timeout()), clock, audit);
    }
}
