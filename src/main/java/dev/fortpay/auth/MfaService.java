package dev.fortpay.auth;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.Crypto;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;

/**
 * Second login step for users who turned on an authenticator app.
 * Fits in: AuthService calls start() after a correct email code, then verify() with the ticket + TOTP code.
 * Like OtpService.verify(), verify() returns a result instead of throwing so the attempt counter is saved.
 */
@Service
public class MfaService {

    private final MfaChallengeRepository challenges;
    private final TotpVerifier totpVerifier;
    private final FortPayProperties properties;
    private final Clock clock;

    public MfaService(MfaChallengeRepository challenges, TotpVerifier totpVerifier, FortPayProperties properties,
            Clock clock) {
        this.challenges = challenges;
        this.totpVerifier = totpVerifier;
        this.properties = properties;
        this.clock = clock;
    }

    /** @return the raw ticket for the client; only its hash is stored */
    @Transactional
    public String start(UUID userId) {
        String ticket = Crypto.randomToken();
        challenges.insert(userId, Crypto.sha256Hex(ticket), Times.now(clock).plus(properties.tokens().mfaChallengeTtl()));
        return ticket;
    }

    /** @return the user id if ticket and code are both right */
    @Transactional
    public Optional<UUID> verify(String ticket, String code) {
        OffsetDateTime now = Times.now(clock);
        return challenges.lockOpen(Crypto.sha256Hex(ticket), now)
                .filter(challenge -> challenge.attempts() < properties.otp().maxAttempts())
                .flatMap(challenge -> check(challenge, code, now));
    }

    private Optional<UUID> check(MfaChallengeRepository.OpenChallenge challenge, String code, OffsetDateTime now) {
        if (!totpVerifier.verifyAndClaim(challenge.userId(), code)) {
            challenges.addAttempt(challenge.id());
            return Optional.empty();
        }
        challenges.markConsumed(challenge.id(), now);
        return Optional.of(challenge.userId());
    }
}
