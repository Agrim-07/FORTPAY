package dev.fortpay.fraud;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.auth.TotpVerifier;
import dev.fortpay.common.Times;
import dev.fortpay.config.FortPayProperties;

/**
 * Part 5: "step-up" = asking for a second factor for ONE risky payment, even though the user is logged in.
 * FortPay's second factor is the authenticator app (TOTP). Two rules make it worth something during an account
 * takeover:
 * - The authenticator must have been turned on at least fortpay.fraud.authenticator-min-age ago (24 h by default).
 *   Otherwise an attacker holding a session would simply enrol their own phone and then approve their own theft.
 * - Email codes are NOT accepted for step-up: in the takeover FortPay's tabletop played, the attacker could read the
 *   victim's inbox, so an emailed code would only confirm the attacker to themselves (decision log).
 * The code is checked by part 1's TotpVerifier (constant time, and a code can be used once: replay protection), inside
 * its own short transaction because claiming the code's time step is a database write.
 */
@Component
public class StepUpVerifier {

    /** What the client has to do to send a CHALLENGEd payment. */
    public enum Outcome { PASSED, WRONG_CODE, CODE_NEEDED, AUTHENTICATOR_NEEDED }

    private final JdbcClient jdbc;
    private final TotpVerifier totp;
    private final TransactionTemplate transaction;
    private final Duration minimumAge;
    private final Clock clock;

    public StepUpVerifier(JdbcClient jdbc, TotpVerifier totp, TransactionTemplate transaction,
            FortPayProperties properties, Clock clock) {
        this.jdbc = jdbc;
        this.totp = totp;
        this.transaction = transaction;
        this.minimumAge = properties.fraud().authenticatorMinAge();
        this.clock = clock;
    }

    public Outcome verify(UUID userId, String code) {
        if (!hasSettledAuthenticator(userId)) {
            return Outcome.AUTHENTICATOR_NEEDED;
        }
        if (code == null || code.isBlank()) {
            return Outcome.CODE_NEEDED;
        }
        Boolean ok = transaction.execute(status -> totp.verifyAndClaim(userId, code));
        return Boolean.TRUE.equals(ok) ? Outcome.PASSED : Outcome.WRONG_CODE;
    }

    private boolean hasSettledAuthenticator(UUID userId) {
        OffsetDateTime enabledBefore = Times.now(clock).minus(minimumAge);
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM users
                               WHERE id = :user AND totp_enabled AND totp_enabled_at <= :before)
                """)
                .param("user", userId).param("before", enabledBefore).query(Boolean.class).single();
    }
}
