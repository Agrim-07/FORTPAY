package dev.fortpay.auth;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;

/**
 * The wording of the login-code email (subject and plain-text body), kept apart from HOW it is sent
 * (SmtpOtpSender), so changing the text never touches mail-server code (Single Responsibility).
 * Security choices in the text:
 * - the code is NOT in the subject: subjects show on lock screens and in notification previews;
 * - it says how long the code works and that FortPay never asks for it: the classic defence against
 *   "read me the code you just got" phone scams;
 * - plain text only: no links or HTML that a phishing copy could imitate.
 */
@Component
public class OtpEmail {

    static final String SUBJECT = "Your FortPay sign-in code";
    private static final String BODY = """
            Your FortPay sign-in code is:

                {code}

            It works once and expires in {minutes} minutes.

            FortPay will never ask you for this code by phone, chat or email. If someone asks for it, they are trying
            to get into your account. If you didn't try to sign in, you can ignore this email.
            """;

    private final long validMinutes;

    public OtpEmail(FortPayProperties properties) {
        this.validMinutes = properties.otp().ttl().toMinutes();
    }

    public String subject() {
        return SUBJECT;
    }

    public String body(String code) {
        return BODY.replace("{code}", code).replace("{minutes}", Long.toString(validMinutes));
    }
}
