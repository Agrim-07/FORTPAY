package dev.fortpay.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * DEV ONLY: "sends" the code by printing it in the app log, so you can log in locally without email.
 * Fits in: it exists only with the dev profile AND fortpay.otp.delivery=console. In any other profile there is
 * no console sender at all, so prod can never leak codes into its logs (ProdSafetyCheck also insists on SMTP).
 * Docker Compose uses real email to Mailpit instead (part 2); this sender is for running the jar on its own.
 */
@Component
@Profile("dev")
@ConditionalOnProperty(name = "fortpay.otp.delivery", havingValue = "console")
public class ConsoleOtpSender implements OtpSender {

    private static final Logger log = LoggerFactory.getLogger(ConsoleOtpSender.class);

    @Override
    public void send(String email, String code) {
        // nosemgrep: fortpay-login-code-logged - printing the code IS this dev-only class's job; it can't exist in prod
        log.warn("DEV OTP for {} is {} (dev profile only: never log codes in production)", email, code);
    }
}
