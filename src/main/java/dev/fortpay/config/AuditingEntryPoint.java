package dev.fortpay.config;

import java.io.IOException;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ClientIp;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Part 4 (closes ISSUE-011): every 401 from Spring Security now leaves a TOKEN_REJECTED line in the audit log.
 * Fits in: SecurityConfig installs this as the resource server's entry point, the code Spring calls when a request to
 * a protected path has no token, or a token that fails a check (bad signature, expired, wrong issuer, ended session).
 * It writes a log-only audit signal (no table row: strangers can send millions of bad tokens) and then lets Spring's
 * own BearerTokenAuthenticationEntryPoint write the standard 401 + WWW-Authenticate answer (Decorator pattern: same
 * interface, one extra job, then hand over).
 * The reason logged is Spring's short description ("Jwt expired at ...", "session has ended"), never the token itself:
 * a token in a log file is a token anyone with log access could replay.
 */
public class AuditingEntryPoint implements AuthenticationEntryPoint {

    private static final String NO_TOKEN = "reason=no_token";

    private final AuditLog audit;
    private final AuthenticationEntryPoint standard = new BearerTokenAuthenticationEntryPoint();

    public AuditingEntryPoint(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException failure)
            throws IOException, ServletException {
        audit.signal(AuditEvent.TOKEN_REJECTED, null, ClientIp.of(request), reason(failure) + " path=" + request.getRequestURI());
        standard.commence(request, response, failure);
    }

    private static String reason(AuthenticationException failure) {
        if (failure instanceof InvalidBearerTokenException invalid) {
            return "reason=invalid_token detail=" + invalid.getMessage();
        }
        return NO_TOKEN;
    }
}
