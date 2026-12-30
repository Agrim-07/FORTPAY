package dev.fortpay.auth;

import java.time.Clock;
import java.util.OptionalLong;
import java.util.UUID;

import org.springframework.stereotype.Service;

/**
 * Answers one question: "is this the right authenticator code for this user, and not a replay?"
 * Fits in: used both when turning MFA on (TotpEnrollmentService) and at every MFA login (MfaService),
 * so the check is written once (Don't Repeat Yourself).
 * Must be called inside a transaction (claimTotpStep writes).
 */
@Service
public class TotpVerifier {

    private final UserRepository users;
    private final SecretCipher cipher;
    private final TotpGenerator totp;
    private final Clock clock;

    public TotpVerifier(UserRepository users, SecretCipher cipher, TotpGenerator totp, Clock clock) {
        this.users = users;
        this.cipher = cipher;
        this.totp = totp;
        this.clock = clock;
    }

    public boolean verifyAndClaim(UUID userId, String code) {
        return users.findEncryptedTotpSecret(userId)
                .map(encrypted -> cipher.decrypt(encrypted, userId.toString()))
                .map(secret -> totp.matchingStep(secret, code, clock.instant()))
                .filter(OptionalLong::isPresent)
                .map(step -> users.claimTotpStep(userId, step.getAsLong()))
                .orElse(false);
    }
}
