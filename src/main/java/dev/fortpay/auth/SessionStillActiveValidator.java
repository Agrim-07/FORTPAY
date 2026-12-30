package dev.fortpay.auth;

import java.util.UUID;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

/**
 * Part 3 (pentest finding PT-02, closes ISSUE-005): an access token is refused once its session has ended.
 * Fits in: JwtConfig adds this to the JWT decoder's checks, after signature, expiry and issuer. The token's "sid"
 * claim names its refresh-token family; logout and refresh-token reuse detection revoke that family, and from then on
 * this check fails, so the copied access token gets 401 at once instead of working until it expires.
 * Cost: one indexed database lookup per authenticated request (measured in the README). The usual alternative is a
 * deny-list of token ids in Redis; FortPay has no Redis yet and the lookup is fast enough at this size.
 * A token without a valid "sid" is refused too: every token FortPay issues since part 3 has one.
 */
@Component
public class SessionStillActiveValidator implements OAuth2TokenValidator<Jwt> {

    private static final OAuth2Error SESSION_ENDED = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
            "This session has ended, please log in again", null);

    private final RefreshTokenRepository refreshTokens;

    public SessionStillActiveValidator(RefreshTokenRepository refreshTokens) {
        this.refreshTokens = refreshTokens;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        UUID sessionId = sessionIdOf(token);
        if (sessionId == null || refreshTokens.isFamilyRevoked(sessionId)) {
            return OAuth2TokenValidatorResult.failure(SESSION_ENDED);
        }
        return OAuth2TokenValidatorResult.success();
    }

    private static UUID sessionIdOf(Jwt token) {
        String claim = token.getClaimAsString(TokenService.SESSION_CLAIM);
        if (claim == null) {
            return null;
        }
        try {
            return UUID.fromString(claim);
        } catch (IllegalArgumentException notAUuid) {
            return null;
        }
    }
}
