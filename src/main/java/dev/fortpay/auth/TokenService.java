package dev.fortpay.auth;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.Crypto;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;

/**
 * Issues access tokens (JWT) and rotates refresh tokens.
 * Rotation with reuse detection (Module 2):
 * every refresh marks the old token "used" and returns a new one in the same family. A thief who copies a
 * refresh token and uses it races the real user: whoever comes second presents an already-used token, and
 * we then revoke the WHOLE family, logging both of them out. The attacker's copy dies within one refresh.
 * rotate() returns a sealed result (Rotated / Rejected) instead of throwing, so the family revocation
 * is committed even though the request fails.
 * Part 3 (pentest finding PT-02): every access token now carries the family id as a "sid" (session id) claim, and
 * SessionStillActiveValidator refuses tokens whose family was revoked. Before, logout ended only the refresh token
 * and a copied access token kept working for up to 10 minutes.
 * Part 4: tokens also say WHAT the user may do ("role" claim) and HOW they logged in ("amr", authentication methods
 * reference, RFC 8176: "otp" for the email code, plus "totp" when an authenticator code was given). The ops API needs
 * ADMIN or SUPPORT and "totp". Rotation re-reads the role, and every role change or freeze ends the user's sessions
 * (OpsService), so a token that carries a role the user no longer has stops working at once.
 */
@Service
public class TokenService {

    /** The possible outcomes of a refresh. "sealed" = only these two classes can implement it. */
    public sealed interface RotationResult permits Rotated, Rejected {
    }

    public record Rotated(UUID userId, TokenPair tokens) implements RotationResult {
    }

    public record Rejected(UUID userId, boolean reuseDetected) implements RotationResult {
    }

    /** Name of the JWT claim that ties an access token to its session (refresh-token family). */
    public static final String SESSION_CLAIM = "sid";
    /** Part 4: the user's role (CUSTOMER, SUPPORT, ADMIN), turned into a Spring authority by JwtConfig. */
    public static final String ROLE_CLAIM = "role";
    /** Part 4: how the user proved who they are (RFC 8176 "amr" values). */
    public static final String METHODS_CLAIM = "amr";
    public static final String METHOD_EMAIL_CODE = "otp";
    public static final String METHOD_AUTHENTICATOR = "totp";

    private final JwtEncoder jwtEncoder;
    private final RefreshTokenRepository refreshTokens;
    private final UserRepository users;
    private final FortPayProperties.Tokens settings;
    private final Clock clock;

    public TokenService(JwtEncoder jwtEncoder, RefreshTokenRepository refreshTokens, UserRepository users,
            FortPayProperties properties, Clock clock) {
        this.jwtEncoder = jwtEncoder;
        this.refreshTokens = refreshTokens;
        this.users = users;
        this.settings = properties.tokens();
        this.clock = clock;
    }

    /**
     * First login: a brand-new refresh-token family.
     *
     * @param mfa true when the user also gave an authenticator (TOTP) code in this login
     */
    @Transactional
    public TokenPair issueFor(User user, boolean mfa) {
        return newPair(new Session(user.id(), UUID.randomUUID(), user.role(), mfa));
    }

    /** Ends every session of one user (part 4: freezes, role changes, playbook PB-01). */
    @Transactional
    public int revokeAllSessionsOf(UUID userId) {
        return refreshTokens.revokeAllOf(userId, Times.now(clock));
    }

    @Transactional
    public RotationResult rotate(String refreshToken) {
        OffsetDateTime now = Times.now(clock);
        return refreshTokens.lockByHash(Crypto.sha256Hex(refreshToken))
                .<RotationResult>map(stored -> rotateStored(stored, now))
                .orElseGet(() -> new Rejected(null, false));
    }

    @Transactional
    public void revokeFamilyOf(String refreshToken) {
        refreshTokens.lockByHash(Crypto.sha256Hex(refreshToken))
                .ifPresent(stored -> refreshTokens.revokeFamily(stored.familyId(), Times.now(clock)));
    }

    private RotationResult rotateStored(RefreshTokenRepository.StoredToken stored, OffsetDateTime now) {
        if (stored.usedAt() != null) {                       // seen before = stolen copy in use
            refreshTokens.revokeFamily(stored.familyId(), now);
            return new Rejected(stored.userId(), true);
        }
        if (stored.revokedAt() != null || !stored.expiresAt().isAfter(now)) {
            return new Rejected(stored.userId(), false);
        }
        Role role = users.findById(stored.userId()).map(User::role).orElse(Role.CUSTOMER);   // part 4: fresh role
        refreshTokens.markUsed(stored.id(), now);
        return new Rotated(stored.userId(), newPair(new Session(stored.userId(), stored.familyId(), role, stored.mfa())));
    }

    /** Everything an access token says about its session (part 4: role and mfa added). */
    private record Session(UUID userId, UUID familyId, Role role, boolean mfa) {

        List<String> methods() {
            return mfa ? List.of(METHOD_EMAIL_CODE, METHOD_AUTHENTICATOR) : List.of(METHOD_EMAIL_CODE);
        }
    }

    private TokenPair newPair(Session session) {
        OffsetDateTime now = Times.now(clock);
        String refreshToken = Crypto.randomToken();
        refreshTokens.insert(session.userId(), session.familyId(), session.mfa(), Crypto.sha256Hex(refreshToken), now,
                now.plus(settings.refreshTokenTtl()));
        return new TokenPair(accessToken(session, now.toInstant()), settings.accessTokenTtl().toSeconds(), refreshToken);
    }

    private String accessToken(Session session, Instant issuedAt) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(settings.issuer())
                .subject(session.userId().toString())   // "who": read back by CurrentUser.id(jwt)
                .issuedAt(issuedAt)
                .expiresAt(issuedAt.plus(settings.accessTokenTtl()))
                .id(UUID.randomUUID().toString())    // "jti": unique id, useful for logs
                .claim(SESSION_CLAIM, session.familyId().toString())   // part 3: lets logout end this token too
                .claim(ROLE_CLAIM, session.role().name())              // part 4: what the user may do
                .claim(METHODS_CLAIM, session.methods())               // part 4: how the user logged in
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }
}
