package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.support.IntegrationTest;

/** A login code is delivered only once the code is really stored: never for a transaction that rolled back. */
class OtpDeliveryTest extends IntegrationTest {

    @Autowired
    private OtpService otpService;
    @Autowired
    private TransactionTemplate transaction;

    @Test
    void aCommittedCodeIsDelivered() throws Exception {
        String email = uniqueEmail("committed");
        call(post("/api/auth/register"), Map.of("email", email, "displayName", "C"), null, null, 202);

        assertThat(otp.lastCodeFor(email)).hasSize(6);
    }

    @Test
    void noEmailWhenTheTransactionRollsBack() {
        String email = uniqueEmail("rolledback");

        transaction.executeWithoutResult(status -> {
            assertThat(otpService.issue(email)).isTrue();   // code stored and event published...
            status.setRollbackOnly();                          // ...then the transaction is rolled back
        });

        assertThatThrownBy(() -> otp.lastCodeFor(email)).isInstanceOf(IllegalStateException.class);
    }
}
