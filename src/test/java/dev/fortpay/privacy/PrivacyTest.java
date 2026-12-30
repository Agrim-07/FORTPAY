package dev.fortpay.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.IntegrationTest;

import tools.jackson.databind.JsonNode;

/** Part 8 (DPDP Act): a customer can download their data and close their account; money records survive. */
class PrivacyTest extends IntegrationTest {

    @Test
    void theExportHoldsMyDataAndNoSecrets() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 10_000);
        transfer(asha, ravi.email(), 2_500, newKey(), 201);

        JsonNode export = call(get("/api/me/export"), null, asha.bearer(), null, 200);

        assertThat(export.get("profile").get("email").asString()).isEqualTo(asha.email());
        assertThat(export.get("balancePaise").asLong()).isEqualTo(7_500);
        assertThat(export.get("transactions")).hasSize(2);                     // the top-up and the transfer
        assertThat(export.get("auditTrail").size()).isPositive();
        assertThat(export.toString()).doesNotContain("totp_secret").doesNotContain("token_hash");
        assertThat(call(get("/api/me/export"), null, ravi.bearer(), null, 200).get("profile").get("email").asString())
                .isEqualTo(ravi.email());                                     // each customer sees only their own
    }

    @Test
    void closingNeedsAnEmptyWalletAndTheEmailTypedAgain() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 1_000);

        call(post("/api/me/close"), Map.of("confirmEmail", "someone@else.dev"), asha.bearer(), null, 400);
        call(post("/api/me/close"), Map.of("confirmEmail", asha.email()), asha.bearer(), null, 409);   // Rs 10 left
        transfer(asha, ravi.email(), 1_000, newKey(), 201);
        call(post("/api/me/close"), Map.of("confirmEmail", asha.email()), asha.bearer(), null, 204);

        call(get("/api/wallet"), null, asha.bearer(), null, 401);              // every session ended
        transfer(ravi, asha.email(), 100, newKey(), 404);                       // nobody can pay a closed account
        assertThat(ledgerAuditor.findProblems()).isEmpty();                      // the ledger is untouched and balanced
        JsonNode raviHistory = call(get("/api/wallet"), null, ravi.bearer(), null, 200).get("recent");
        assertThat(raviHistory.toString()).doesNotContain(asha.email()).contains("closed.fortpay.invalid");
    }

    @Test
    void theSameEmailCanStartAFreshAccountAfterClosing() throws Exception {
        TestUser asha = signUp("asha");
        call(post("/api/me/close"), Map.of("confirmEmail", asha.email()), asha.bearer(), null, 204);

        call(post("/api/auth/register"), Map.of("email", asha.email(), "displayName", "asha"), null, null, 202);
        JsonNode tokens = call(post("/api/auth/otp/verify"), Map.of("email", asha.email(), "code", otp.lastCodeFor(asha.email())),
                null, null, 200);
        String bearer = "Bearer " + tokens.get("accessToken").asString();
        assertThat(call(get("/api/wallet"), null, bearer, null, 200).get("balancePaise").asLong()).isZero();
    }
}
