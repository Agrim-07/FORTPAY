package dev.fortpay.config;

import static org.springframework.security.authorization.AuthorityAuthorizationManager.hasAnyRole;
import static org.springframework.security.authorization.AuthorityAuthorizationManager.hasRole;
import static org.springframework.security.authorization.AuthorizationManagers.allOf;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.header.writers.StaticHeadersWriter;

import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.Role;

/**
 * Who may call what, and which security headers every response carries.
 * Fits in: Spring Security runs a chain of filters before any controller. This class builds that chain.
 * - Public: login endpoints, the gateway webhooks (they prove themselves with an HMAC instead), health check.
 * - Everything else needs "Authorization: Bearer <access JWT>", checked by the resource-server filter.
 * - Stateless: no server sessions and no cookies, which is also why CSRF protection is not needed here
 *   (CSRF abuses cookies that browsers send automatically; a Bearer header is never sent automatically).
 * Part 4 (Module 5): the ops API for incident responders. Reading (GET) needs role SUPPORT or ADMIN; changing anything
 * needs ADMIN. Both also need a session opened with an authenticator code (AuthenticatorUsed). Every 401 and 403 now
 * writes an audit line (AuditingEntryPoint, AuditingAccessDeniedHandler) for the SIEM.
 */
@Configuration
public class SecurityConfig {

    /** This is a JSON API: nothing should ever be loaded, framed or run from its responses. */
    private static final String CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
    private static final long ONE_YEAR_SECONDS = 31_536_000L;
    /** Browser features this API never needs. */
    private static final String PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()";

    private static final String OPS_PATHS = "/api/ops/**";

    @Bean
    public SecurityFilterChain apiSecurity(HttpSecurity http, AuditLog audit) throws Exception {
        AuthorizationManager<RequestAuthorizationContext> authenticator = new AuthenticatorUsed();
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/auth/**").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/webhooks/*").permitAll()   // one path segment only
                        .requestMatchers(HttpMethod.GET, "/actuator/health").permitAll()
                        .requestMatchers(HttpMethod.GET, OPS_PATHS).access(allOf(
                                hasAnyRole(Role.SUPPORT.name(), Role.ADMIN.name()), authenticator))
                        .requestMatchers(OPS_PATHS).access(allOf(hasRole(Role.ADMIN.name()), authenticator))
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth -> oauth
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(JwtConfig.roleAwareConverter()))
                        .authenticationEntryPoint(new AuditingEntryPoint(audit))
                        .accessDeniedHandler(new AuditingAccessDeniedHandler(audit)))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                        .frameOptions(frame -> frame.deny())
                        .referrerPolicy(ref -> ref.policy(ReferrerPolicy.NO_REFERRER))
                        .httpStrictTransportSecurity(hsts -> hsts
                                .maxAgeInSeconds(ONE_YEAR_SECONDS).includeSubDomains(true))
                        .addHeaderWriter(new StaticHeadersWriter("Permissions-Policy", PERMISSIONS_POLICY)));
        return http.build();
    }

    /** There are no passwords in FortPay. This bean also stops Spring Boot from creating a default user. */
    @Bean
    public UserDetailsService noPasswordLogins() {
        return username -> {
            throw new UsernameNotFoundException("FortPay has no password logins");
        };
    }
}
