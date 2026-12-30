package dev.fortpay.common;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Finds the caller's IP address for rate limiting and the audit log.
 * Fits in: we use getRemoteAddr() only. Headers like X-Forwarded-For can be typed by anyone, so
 * we never read them ourselves; behind a real proxy, Spring's server.forward-headers-strategy
 * (set in application-prod.yml) rewrites getRemoteAddr() safely.
 */
public final class ClientIp {

    private ClientIp() {
    }

    public static String of(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
