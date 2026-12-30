package dev.fortpay.auth;

import java.time.Clock;
import java.time.OffsetDateTime;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.Crypto;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.config.SecretKeys;

/**
 * Creates and checks the 6-digit email codes that replace passwords.
 * Fits in: AuthService calls issue() and verify(). Design (Module 2):
 * - only an HMAC of (email + code) is stored, keyed with a server-side "pepper", so a database leak
 *   doesn't reveal codes (and 1,000,000 possible codes can't be brute-forced offline without the pepper);
 * - codes expire after a few minutes and allow a few wrong tries;
 * - each email can request only a few codes per window (stops email bombing and guessing via new codes).
 * verify() returns true/false instead of throwing, so the "wrong attempt" counter is committed even when
 * the caller then rejects the login (a thrown exception would roll the counter back).
 * Part 2: issue() no longer sends the code itself. It publishes an OtpIssued event; OtpDelivery sends it after
 * this transaction commits, on another thread (see OtpDelivery for why).
 */
@Service
public class OtpService {

    private static final int CODE_RANGE = 1_000_000;   // 000000..999999
    private static final String CODE_FORMAT = "%06d";  // keep leading zeros: 7 -> "000007"

    private final OtpChallengeRepository challenges;
    private final ApplicationEventPublisher events;
    private final FortPayProperties.Otp settings;
    private final byte[] pepper;
    private final Clock clock;

    public OtpService(OtpChallengeRepository challenges, ApplicationEventPublisher events, FortPayProperties properties,
            SecretKeys keys, Clock clock) {
        this.challenges = challenges;
        this.events = events;
        this.settings = properties.otp();
        this.pepper = keys.otpPepper();
        this.clock = clock;
    }

    /** @return false if this email already asked for too many codes recently (nothing is sent then) */
    @Transactional
    public boolean issue(String email) {
        OffsetDateTime now = Times.now(clock);
        if (challenges.countCreatedSince(email, now.minus(settings.requestWindow())) >= settings.maxRequestsPerWindow()) {
            return false;
        }
        String code = CODE_FORMAT.formatted(Crypto.randomInt(CODE_RANGE));
        challenges.insert(email, fingerprint(email, code), now, now.plus(settings.ttl()));
        events.publishEvent(new OtpIssued(email, code));   // delivered by OtpDelivery after commit
        return true;
    }

    @Transactional
    public boolean verify(String email, String code) {
        OffsetDateTime now = Times.now(clock);
        return challenges.lockLatestOpen(email, now)
                .map(challenge -> check(challenge, email, code, now))
                .orElse(false);
    }

    private boolean check(OtpChallengeRepository.Challenge challenge, String email, String code, OffsetDateTime now) {
        if (challenge.attempts() >= settings.maxAttempts()) {
            return false;
        }
        if (!Crypto.constantTimeEquals(challenge.codeHmac(), fingerprint(email, code))) {
            challenges.addAttempt(challenge.id());
            return false;
        }
        challenges.markConsumed(challenge.id(), now);   // a code works once
        return true;
    }

    /** Binding the email into the HMAC means a code issued for one account is useless for any other. */
    private String fingerprint(String email, String code) {
        return Crypto.hmacSha256Hex(pepper, email + ":" + code);
    }
}
