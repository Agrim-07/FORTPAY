package dev.fortpay.config;

import java.io.IOException;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandler;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Part 4: a logged-in user calling something their role doesn't allow (a customer trying the ops API) gets 403 AND an
 * ACCESS_DENIED audit line, so the SIEM can see someone probing for admin endpoints.
 * Same shape as AuditingEntryPoint: log the signal, then hand over to Spring's standard Bearer-token 403 handler.
 */
public class AuditingAccessDeniedHandler implements AccessDeniedHandler {

    private final AuditLog audit;
    private final AccessDeniedHandler standard = new BearerTokenAccessDeniedHandler();

    public AuditingAccessDeniedHandler(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException denied)
            throws IOException, ServletException {
        Authentication caller = SecurityContextHolder.getContext().getAuthentication();
        audit.signal(AuditEvent.ACCESS_DENIED, CurrentUser.idOrNull(caller), ClientIp.of(request),
                request.getMethod() + " " + request.getRequestURI());
        standard.handle(request, response, denied);
    }
}
