package dev.fortpay.config;

import java.util.Set;

import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import dev.fortpay.config.RateLimitPolicy.KeySource;
import dev.fortpay.ratelimit.RateLimiters;

/**
 * Attaches the rate limits to routes (part 3, pentest findings PT-01, PT-04, PT-06).
 * - login endpoints: per IP, every method (the classic guessing / account-spam target);
 * - gateway webhooks: per IP, generous (real gateways send bursts), so strangers can't flood the audit table;
 * - money-moving POSTs: per user, so a stolen or scripted account can't open hundreds of gateway orders a minute.
 * The patterns are matched by Spring MVC on the decoded path, exactly like the controller mappings.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    private static final Set<HttpMethod> ANY_METHOD = Set.of(HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT,
            HttpMethod.PATCH, HttpMethod.DELETE);
    private static final Set<HttpMethod> WRITES = Set.of(HttpMethod.POST);

    private final FortPayProperties.Limits limits;
    private final RateLimiters limiters;

    public WebConfig(FortPayProperties properties, RateLimiters limiters) {
        this.limits = properties.limits();
        this.limiters = limiters;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new RateLimitInterceptor(
                        new RateLimitPolicy("auth", limits.authRequestsPerMinute(), ANY_METHOD, KeySource.CLIENT_IP), limiters))
                .addPathPatterns("/api/auth/**");
        registry.addInterceptor(new RateLimitInterceptor(
                        new RateLimitPolicy("webhooks", limits.webhookRequestsPerMinute(), ANY_METHOD, KeySource.CLIENT_IP),
                        limiters))
                .addPathPatterns("/api/webhooks/**");
        registry.addInterceptor(new RateLimitInterceptor(
                        new RateLimitPolicy("money", limits.moneyRequestsPerMinute(), WRITES, KeySource.USER), limiters))
                .addPathPatterns("/api/transfers", "/api/transfers/**", "/api/topups", "/api/topups/**",
                        "/api/assistant/drafts/**",   // part 7: confirming a draft is a transfer
                        "/api/cards", "/api/cards/**", "/api/me/close");   // part 8: each call reaches the gateway or wipes data
    }
}
