package dev.fortpay.auth;

import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;

/**
 * Turns on authenticator-app MFA in two steps:
 * 1) setup: create a secret, store it encrypted, show it (and the otpauth:// link) once;
 * 2) enable: the user proves their app works by sending a current code; only then is MFA switched on,
 *    so nobody locks themselves out with a mistyped secret.
 * Fits in: called by ProfileController (/api/me/totp/...).
 */
@Service
public class TotpEnrollmentService {

    /** What the user needs to add FortPay to their authenticator app. */
    public record TotpSetup(String secret, String otpauthUri) {
    }

    private final UserRepository users;
    private final SecretCipher cipher;
    private final TotpGenerator totp;
    private final TotpVerifier verifier;
    private final AuditLog audit;

    public TotpEnrollmentService(UserRepository users, SecretCipher cipher, TotpGenerator totp,
            TotpVerifier verifier, AuditLog audit) {
        this.users = users;
        this.cipher = cipher;
        this.totp = totp;
        this.verifier = verifier;
        this.audit = audit;
    }

    @Transactional
    public TotpSetup start(UUID userId) {
        User user = users.findById(userId).orElseThrow(() -> ApiException.notFound("user_not_found", "User not found"));
        if (user.totpEnabled()) {
            throw ApiException.conflict("totp_already_enabled", "Authenticator app is already turned on");
        }
        String secret = totp.newSecret();
        users.storeTotpSecret(userId, cipher.encrypt(secret, userId.toString()));
        return new TotpSetup(secret, totp.otpauthUri(secret, user.email()));
    }

    @Transactional
    public void confirm(UUID userId, String code, String ip) {
        if (!verifier.verifyAndClaim(userId, code)) {
            throw ApiException.badRequest("invalid_totp_code", "That code is not right. Check your app and try again");
        }
        users.enableTotp(userId);
        audit.record(AuditEvent.TOTP_ENABLED, userId, ip, null);
    }
}
