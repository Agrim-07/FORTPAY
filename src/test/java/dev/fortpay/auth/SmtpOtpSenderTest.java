package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.GreenMailUtil;
import com.icegreen.greenmail.util.ServerSetupTest;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.gateway.Provider;
import dev.fortpay.support.TestProperties;
import jakarta.mail.internet.MimeMessage;

/** Real SMTP delivery of a login code, into GreenMail (an in-memory mail server started by the test). */
class SmtpOtpSenderTest {

    @RegisterExtension
    static final GreenMailExtension MAIL_SERVER = new GreenMailExtension(ServerSetupTest.SMTP);

    private final FortPayProperties properties =
            TestProperties.withDelivery(FortPayProperties.Otp.Delivery.SMTP, Provider.FAKE);
    private final SmtpOtpSender sender = new SmtpOtpSender(mailSender(), new OtpEmail(properties), properties);

    private static JavaMailSenderImpl mailSender() {
        JavaMailSenderImpl mail = new JavaMailSenderImpl();
        mail.setHost("127.0.0.1");
        mail.setPort(ServerSetupTest.SMTP.getPort());
        return mail;
    }

    @Test
    void sendsThePlainTextCodeEmailToTheUser() throws Exception {
        sender.send("asha@example.com", "042719");

        MimeMessage[] received = MAIL_SERVER.getReceivedMessages();
        assertThat(received).hasSize(1);
        MimeMessage email = received[0];
        assertThat(email.getAllRecipients()).extracting(Object::toString).containsExactly("asha@example.com");
        assertThat(email.getFrom()[0]).hasToString("no-reply@fortpay.test");
        assertThat(email.getSubject()).isEqualTo(OtpEmail.SUBJECT).doesNotContain("042719");   // not on lock screens
        String body = GreenMailUtil.getBody(email);
        assertThat(body).contains("042719", "expires in 5 minutes", "never ask you for this code");
        assertThat(email.getContentType()).startsWith("text/plain");
    }

    @Test
    void anAddressCarryingExtraHeadersIsRefusedNotSent() {
        assertThatThrownBy(() -> sender.send("asha@example.com\r\nBcc: thief@evil.test", "042719"))
                .isInstanceOf(MailException.class);
        assertThatThrownBy(() -> sender.send("asha@example.com, thief@evil.test", "042719"))
                .isInstanceOf(MailException.class);
        assertThat(MAIL_SERVER.getReceivedMessages()).isEmpty();
    }
}
