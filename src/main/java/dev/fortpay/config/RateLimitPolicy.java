package dev.fortpay.config;

import java.util.Set;

import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import dev.fortpay.common.ClientIp;
import jakarta.servlet.http.HttpServletRequest;

/**
 * One rate limit: a name, how many requests per minute, which HTTP methods it counts and WHO it counts per.
 * Fits in: WebConfig creates three policies (login, webhooks, money) and hands each to a RateLimitInterceptor.
 * Adding a fourth limit is one more policy, with no change to the interceptor (Open/Closed principle).
 */
public record RateLimitPolicy(String name, int requestsPerMinute, Set<HttpMethod> methods, KeySource keySource) {

    public RateLimitPolicy {
        methods = Set.copyOf(methods);
    }

    /** Which requests share one bucket. */
    public enum KeySource {
        /** Per caller IP: for public endpoints, where we don't know who the caller is yet. */
        CLIENT_IP {
            @Override
            String keyOf(HttpServletRequest request) {
                return "ip:" + ClientIp.of(request);
            }
        },
        /**
         * Per logged-in user (the JWT's subject), so one user can't get around the limit by changing IP, and many
         * users behind one office IP don't share a bucket. Falls back to the IP if nobody is logged in.
         */
        USER {
            @Override
            String keyOf(HttpServletRequest request) {
                Authentication auth = SecurityContextHolder.getContext().getAuthentication();
                return auth != null && auth.isAuthenticated() ? "user:" + auth.getName() : CLIENT_IP.keyOf(request);
            }
        };

        abstract String keyOf(HttpServletRequest request);
    }

    boolean counts(HttpServletRequest request) {
        return methods.contains(HttpMethod.valueOf(request.getMethod()));
    }

    String keyOf(HttpServletRequest request) {
        return keySource.keyOf(request);
    }
}
