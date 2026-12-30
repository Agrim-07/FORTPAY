package dev.fortpay.common;

import java.util.UUID;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * Reads "who is calling" from a verified JWT.
 * Fits in: controllers receive the Jwt that Spring Security already checked
 * (signature, expiry, issuer); the user id is the token's "sub" (subject) claim.
 * Every wallet query is filtered by this id, which is what stops IDOR (reading other people's data).
 */
public final class CurrentUser {

    private CurrentUser() {
    }

    public static UUID id(Jwt jwt) {
        String subject = jwt.getSubject();
        if (subject == null) {   // our tokens always have "sub"; a token without one is not ours
            throw ApiException.unauthorized("invalid_token", "Token has no subject");
        }
        return UUID.fromString(subject);
    }

    /** Part 4: the caller's id for audit lines written outside a controller, or null if nobody is logged in. */
    public static UUID idOrNull(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken token) {
            return id(token.getToken());
        }
        return null;
    }
}
