package dev.fortpay.config;

import java.util.List;
import java.util.function.Supplier;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import dev.fortpay.auth.TokenService;

/**
 * Part 4: an authorization rule, "this session was opened with an authenticator-app code too".
 * Fits in: SecurityConfig combines it with the role check for /api/ops/**, so an admin whose email inbox was taken
 * over still can't freeze accounts or hand out roles: the attacker would also need the admin's phone.
 * It reads the access token's "amr" claim (written by TokenService); a token without the claim never passes.
 */
public final class AuthenticatorUsed implements AuthorizationManager<RequestAuthorizationContext> {

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
            RequestAuthorizationContext context) {
        return new AuthorizationDecision(usedAuthenticator(authentication.get()));
    }

    private static boolean usedAuthenticator(Authentication authentication) {
        if (!(authentication instanceof JwtAuthenticationToken token)) {
            return false;
        }
        List<String> methods = token.getToken().getClaimAsStringList(TokenService.METHODS_CLAIM);
        return methods != null && methods.contains(TokenService.METHOD_AUTHENTICATOR);
    }
}
