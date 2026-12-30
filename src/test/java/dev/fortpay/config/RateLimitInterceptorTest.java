package dev.fortpay.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import dev.fortpay.config.RateLimitPolicy.KeySource;
import dev.fortpay.ratelimit.LocalRateLimiters;

/**
 * Unit test of one rate-limit policy (part 3): with 3 per minute, the 4th request from the same key gets 429 with
 * Retry-After; other keys and uncounted methods are unaffected; per-user policies count users, not IPs.
 */
class RateLimitInterceptorTest {

    private static final Object NO_HANDLER = new Object();

    @AfterEach
    void logOut() {
        SecurityContextHolder.clearContext();
    }

    private static boolean allowed(RateLimitInterceptor interceptor, String method, String ip) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/anything");
        request.setRemoteAddr(ip);
        MockHttpServletResponse response = new MockHttpServletResponse();
        boolean carryOn = interceptor.preHandle(request, response, NO_HANDLER);
        if (!carryOn) {
            assertThat(response.getStatus()).isEqualTo(429);
            assertThat(response.getHeader("Retry-After")).isEqualTo("20");   // 60 s / 3 tokens
            assertThat(response.getContentAsString()).contains("rate_limited");
        }
        return carryOn;
    }

    @Test
    void perIpPolicyBlocksTheFourthRequestFromOneIpOnly() throws Exception {
        var interceptor = new RateLimitInterceptor(new RateLimitPolicy("auth", 3, Set.of(HttpMethod.POST), KeySource.CLIENT_IP), new LocalRateLimiters());
        for (int i = 0; i < 3; i++) {
            assertThat(allowed(interceptor, "POST", "203.0.113.7")).isTrue();
        }
        assertThat(allowed(interceptor, "POST", "203.0.113.7")).isFalse();
        assertThat(allowed(interceptor, "POST", "203.0.113.8")).isTrue();     // another IP has its own bucket
        assertThat(allowed(interceptor, "GET", "203.0.113.7")).isTrue();      // GET isn't counted by this policy
    }

    @Test
    void perUserPolicyFollowsTheUserAcrossIps() throws Exception {
        var interceptor = new RateLimitInterceptor(new RateLimitPolicy("money", 3, Set.of(HttpMethod.POST), KeySource.USER), new LocalRateLimiters());
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("user-1", null, "USER"));
        for (int i = 0; i < 3; i++) {
            assertThat(allowed(interceptor, "POST", "198.51.100." + i)).isTrue();   // a new IP each time
        }
        assertThat(allowed(interceptor, "POST", "198.51.100.99")).isFalse();
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("user-2", null, "USER"));
        assertThat(allowed(interceptor, "POST", "198.51.100.99")).isTrue();
    }
}
