package dev.fortpay.auth;

import java.nio.charset.StandardCharsets;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.MailPreparationException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

/**
 * Sends login codes as real emails over SMTP (part 2; replaces "no sender in prod" from part 1).
 * Fits in: active when fortpay.otp.delivery=smtp. JavaMailSender is created by Spring Boot from spring.mail.*
 * (host, port, username, password, timeouts, STARTTLS). In dev, Docker Compose points it at Mailpit, a fake mail
 * server with a web inbox, so nothing ever leaves your machine.
 * The recipient is parsed STRICTLY (InternetAddress(..., true)): an address carrying extra header text such as
 * "a@x.com\r\nBcc: attacker@y.com" is refused instead of becoming a second recipient (email header injection).
 * The code is never logged here.
 */
@Component
@ConditionalOnProperty(name = "fortpay.otp.delivery", havingValue = "smtp")
public final class SmtpOtpSender implements OtpSender {   // final: constructor may refuse settings

    private final JavaMailSender mailSender;
    private final OtpEmail email;
    private final InternetAddress from;

    public SmtpOtpSender(JavaMailSender mailSender, OtpEmail email, FortPayProperties properties) {
        this.mailSender = mailSender;
        this.email = email;
        this.from = strictAddress(properties.otp().mailFrom());
    }

    @Override
    public void send(String to, String code) {
        MimeMessage message = mailSender.createMimeMessage();
        try {
            MimeMessageHelper helper = new MimeMessageHelper(message, StandardCharsets.UTF_8.name());
            helper.setFrom(from);
            helper.setTo(strictAddress(to));
            helper.setSubject(email.subject());
            helper.setText(email.body(code));          // plain text (the "false"-for-HTML default)
        } catch (MessagingException e) {
            throw new MailPreparationException("Could not build the login-code email", e);
        }
        mailSender.send(message);   // throws Spring's (unchecked) MailException if the server refuses or times out
    }

    private static InternetAddress strictAddress(String address) {
        try {
            return new InternetAddress(address, true);
        } catch (MessagingException e) {
            throw new MailPreparationException("Not a single, valid email address", e);
        }
    }
}
