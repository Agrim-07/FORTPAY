package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.TestPropertySource;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.GreenMailUtil;
import com.icegreen.greenmail.util.ServerSetupTest;

import dev.fortpay.support.IntegrationTest;
import jakarta.mail.internet.MimeMessage;

/**
 * End to end with REAL email: register -> FortPay emails a code over SMTP (to GreenMail) -> the code from the email
 * logs the user in. Also proves the code never appears in the application log on this path.
 */
@TestPropertySource(properties = {
    "fortpay.otp.delivery=smtp",
    "spring.mail.host=127.0.0.1",
    "spring.mail.port=3025"                    // ServerSetupTest.SMTP's port
})
@ExtendWith(OutputCaptureExtension.class)
class EmailLoginFlowTest extends IntegrationTest {

    @RegisterExtension
    static final GreenMailExtension MAIL_SERVER = new GreenMailExtension(ServerSetupTest.SMTP);

    private static final Pattern SIX_DIGITS = Pattern.compile("\\b(\\d{6})\\b");

    @Test
    void theCodeInTheEmailLogsTheUserIn(CapturedOutput output) throws Exception {
        String email = uniqueEmail("mailbox");

        call(post("/api/auth/register"), Map.of("email", email, "displayName", "Mailbox"), null, null, 202);

        MimeMessage[] inbox = MAIL_SERVER.getReceivedMessages();
        assertThat(inbox).hasSize(1);
        Matcher code = SIX_DIGITS.matcher(GreenMailUtil.getBody(inbox[0]));
        assertThat(code.find()).isTrue();
        call(post("/api/auth/otp/verify"), Map.of("email", email, "code", code.group(1)), null, null, 200);
        assertThat(output.getAll()).doesNotContain(code.group(1));
    }

    @Test
    void unknownEmailsGetTheSameAnswerAndNoEmail() throws Exception {
        call(post("/api/auth/otp/request"), Map.of("email", uniqueEmail("nobody")), null, null, 202);

        assertThat(MAIL_SERVER.getReceivedMessages()).isEmpty();
    }
}
