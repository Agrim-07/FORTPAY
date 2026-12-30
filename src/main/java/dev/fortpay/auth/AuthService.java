package dev.fortpay.auth;

import java.util.UUID;

import org.springframework.stereotype.Service;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.EmailAddress;

/**
 * The login story, step by step (a "facade" over the smaller auth services):
 * register -> email code -> (authenticator code if turned on) -> tokens -> refresh -> logout.
 * Fits in: AuthController calls one method per endpoint. This class decides WHAT happens; the services
 * it calls decide HOW. It is deliberately not @Transactional itself: each step commits on its own, so a
 * failed attempt is counted and audited even though the request then fails.
 * Anti-enumeration: register and requestCode answer the same way whether or not the email exists,
 * so nobody can use them to find out who has a FortPay account. Part 3: they also take the same TIME (ResponseTimeFloor).
 * Part 4: a frozen account (an incident responder stopped it, playbook PB-01) can't finish a login. The refusal comes
 * only AFTER a correct code, so it tells nothing to someone who doesn't own the inbox.
 */
@Service
public class AuthService {

    private static final String INVALID_CODE = "That code is wrong or has expired";

    private final UserRegistration registration;
    private final UserRepository users;
    private final OtpService otpService;
    private final MfaService mfaService;
    private final TokenService tokenService;
    private final AuditLog audit;
    private final ResponseTimeFloor sameTime;

    public AuthService(UserRegistration registration, UserRepository users, OtpService otpService,
            MfaService mfaService, TokenService tokenService, AuditLog audit, ResponseTimeFloor sameTime) {
        this.registration = registration;
        this.users = users;
        this.otpService = otpService;
        this.mfaService = mfaService;
        this.tokenService = tokenService;
        this.audit = audit;
        this.sameTime = sameTime;
    }

    public void register(String rawEmail, String displayName, String ip) {
        String email = EmailAddress.normalize(rawEmail);
        sameTime.run(() -> {
            registration.registerIfNew(email, displayName.trim(), ip);
            sendCodeIfRegistered(email, ip);
        });
    }

    public void requestCode(String rawEmail, String ip) {
        String email = EmailAddress.normalize(rawEmail);
        sameTime.run(() -> sendCodeIfRegistered(email, ip));
    }

    private void sendCodeIfRegistered(String email, String ip) {
        users.findByEmail(email).ifPresent(user -> {
            if (otpService.issue(email)) {
                audit.record(AuditEvent.LOGIN_OTP_SENT, user.id(), ip, null);
            }
        });
    }

    public LoginResult verifyCode(String rawEmail, String code, String ip) {
        String email = EmailAddress.normalize(rawEmail);
        User user = users.findByEmail(email).orElseThrow(AuthService::invalidCode);
        if (!otpService.verify(email, code)) {
            audit.record(AuditEvent.LOGIN_OTP_FAILED, user.id(), ip, null);
            throw invalidCode();
        }
        refuseIfFrozen(user, ip);
        if (user.totpEnabled()) {
            audit.record(AuditEvent.MFA_REQUIRED, user.id(), ip, null);
            return new LoginResult.MfaRequired(mfaService.start(user.id()));
        }
        return new LoginResult.LoggedIn(loggedIn(user, false, ip));
    }

    public TokenPair verifyMfa(String mfaToken, String code, String ip) {
        UUID userId = mfaService.verify(mfaToken, code).orElseThrow(() -> {
            audit.record(AuditEvent.MFA_FAILED, null, ip, null);
            return invalidCode();
        });
        User user = users.findById(userId).orElseThrow(AuthService::invalidCode);
        refuseIfFrozen(user, ip);      // the account may have been frozen between the two steps
        return loggedIn(user, true, ip);
    }

    public TokenPair refresh(String refreshToken, String ip) {
        return switch (tokenService.rotate(refreshToken)) {
            case TokenService.Rotated rotated -> {
                audit.record(AuditEvent.REFRESH_ROTATED, rotated.userId(), ip, null);
                yield rotated.tokens();
            }
            case TokenService.Rejected rejected -> {
                if (rejected.reuseDetected()) {
                    audit.record(AuditEvent.REFRESH_REUSE_DETECTED, rejected.userId(), ip, "all sessions revoked");
                }
                throw ApiException.unauthorized("invalid_refresh_token", "Please log in again");
            }
        };
    }

    public void logout(String refreshToken, String ip) {
        tokenService.revokeFamilyOf(refreshToken);
        audit.record(AuditEvent.LOGGED_OUT, null, ip, null);
    }

    private TokenPair loggedIn(User user, boolean mfa, String ip) {
        audit.record(AuditEvent.LOGIN_SUCCEEDED, user.id(), ip, mfa ? "mfa=totp" : "mfa=none");
        return tokenService.issueFor(user, mfa);
    }

    private void refuseIfFrozen(User user, String ip) {
        if (user.frozen()) {
            audit.record(AuditEvent.LOGIN_BLOCKED_FROZEN, user.id(), ip, null);
            throw ApiException.forbidden("account_frozen", "This account is on hold. Please contact FortPay support");
        }
    }

    private static ApiException invalidCode() {
        return ApiException.unauthorized("invalid_code", INVALID_CODE);
    }
}
