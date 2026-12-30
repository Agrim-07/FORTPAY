package dev.fortpay.config;

import java.io.IOException;
import java.time.Duration;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.servlet.HandlerInterceptor;

import dev.fortpay.ratelimit.RateLimiter;
import dev.fortpay.ratelimit.RateLimiters;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Enforces one RateLimitPolicy: an empty bucket means 429 Too Many Requests, before the controller runs.
 * Fits in: a Spring MVC HandlerInterceptor (registered in WebConfig) runs AFTER Spring Security and AFTER Spring has
 * decided which controller method will handle the request, but BEFORE that method reads the body.
 * Part 3 (pentest finding PT-01): this replaced AuthRateLimitFilter, a servlet filter that compared the raw URL text
 * with "/api/auth/". "/api/%61uth/otp/verify" is not that text, so the filter let it through, yet Spring decodes %61 to
 * "a" and runs the login code anyway: an attacker could guess codes and register accounts with no limit. An
 * interceptor is attached to the ROUTE ("/api/auth/**" as Spring matches it after decoding), so every spelling that
 * reaches a login endpoint is counted. Rule learned: enforce a check at the same layer that decides what runs.
 */
public class RateLimitInterceptor implements HandlerInterceptor {

    private static final Duration ONE_MINUTE = Duration.ofMinutes(1);
    private static final String RATE_LIMITED_BODY =
            "{\"error\":\"rate_limited\",\"message\":\"Too many requests, try again in a minute\"}";

    private final RateLimitPolicy policy;
    private final RateLimiter buckets;

    /** Part 6: the buckets come from RateLimiters, so they live in memory or in Redis (shared by every instance). */
    public RateLimitInterceptor(RateLimitPolicy policy, RateLimiters limiters) {
        this.policy = policy;
        this.buckets = limiters.create(policy.name(), policy.requestsPerMinute(), ONE_MINUTE);
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if (!policy.counts(request) || buckets.tryConsume(policy.keyOf(request))) {
            return true;   // carry on to the controller
        }
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader("Retry-After", String.valueOf(buckets.secondsPerToken()));
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(RATE_LIMITED_BODY);
        return false;      // stop here: the controller never runs
    }

    public String policyName() {
        return policy.name();
    }
}
