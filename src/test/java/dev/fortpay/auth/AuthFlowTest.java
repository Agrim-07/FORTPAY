package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.time.Duration;
import java.util.Map;

import org.apache.commons.codec.binary.Base32;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import dev.fortpay.support.IntegrationTest;
import tools.jackson.databind.JsonNode;

/** End-to-end login security: codes, MFA, token rotation and token tampering, against real PostgreSQL. */
class AuthFlowTest extends IntegrationTest {

    @Autowired
    private TotpGenerator totp;

    @Test
    void registerThenLoginWithEmailCodeGivesWorkingTokens() throws Exception {
        TestUser user = signUp("asha");
        JsonNode me = call(get("/api/me"), null, user.bearer(), null, 200);
        assertThat(me.get("email").asString()).isEqualTo(user.email());
        assertThat(me.has("totpSecretEnc")).isFalse();
    }

    @Test
    void unknownAndKnownEmailsGetTheSameAnswer() throws Exception {
        TestUser user = signUp("known");
        JsonNode known = call(post("/api/auth/otp/request"), Map.of("email", user.email()), null, null, 202);
        JsonNode unknown = call(post("/api/auth/otp/request"), Map.of("email", uniqueEmail("ghost")), null, null, 202);
        assertThat(known).isEqualTo(unknown);
    }

    @Test
    void codeLocksAfterFiveWrongTriesEvenIfTheRightCodeComesNext() throws Exception {
        String email = uniqueEmail("guesser");
        call(post("/api/auth/register"), Map.of("email", email, "displayName", "G"), null, null, 202);
        String realCode = otp.lastCodeFor(email);
        String wrongCode = realCode.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < 5; i++) {
            call(post("/api/auth/otp/verify"), Map.of("email", email, "code", wrongCode), null, null, 401);
        }
        call(post("/api/auth/otp/verify"), Map.of("email", email, "code", realCode), null, null, 401);
    }

    @Test
    void codeExpiresAfterFiveMinutesAndWorksOnlyOnce() throws Exception {
        String email = uniqueEmail("slow");
        call(post("/api/auth/register"), Map.of("email", email, "displayName", "S"), null, null, 202);
        clock.advance(Duration.ofMinutes(6));
        call(post("/api/auth/otp/verify"), Map.of("email", email, "code", otp.lastCodeFor(email)), null, null, 401);

        call(post("/api/auth/otp/request"), Map.of("email", email), null, null, 202);
        Map<String, String> body = Map.of("email", email, "code", otp.lastCodeFor(email));
        call(post("/api/auth/otp/verify"), body, null, null, 200);
        call(post("/api/auth/otp/verify"), body, null, null, 401);
    }

    @Test
    void onlyThreeCodesPerFifteenMinutes() throws Exception {
        String email = uniqueEmail("spammer");
        call(post("/api/auth/register"), Map.of("email", email, "displayName", "S"), null, null, 202); // code 1
        String third = null;
        for (int i = 0; i < 2; i++) {                                                                   // codes 2, 3
            call(post("/api/auth/otp/request"), Map.of("email", email), null, null, 202);
            third = otp.lastCodeFor(email);
        }
        call(post("/api/auth/otp/request"), Map.of("email", email), null, null, 202);                  // not sent
        assertThat(otp.lastCodeFor(email)).isEqualTo(third);
    }

    @Test
    void refreshTokenRotatesAndReuseLogsEveryoneOut() throws Exception {
        TestUser user = signUp("rotator");
        JsonNode rotated = call(post("/api/auth/token/refresh"), Map.of("refreshToken", user.refreshToken()), null, null, 200);
        String newRefresh = rotated.get("refreshToken").asString();
        assertThat(newRefresh).isNotEqualTo(user.refreshToken());

        // An attacker replays the OLD token: rejected, and the whole family is revoked...
        call(post("/api/auth/token/refresh"), Map.of("refreshToken", user.refreshToken()), null, null, 401);
        // ...so the real user's newest token stops working too.
        call(post("/api/auth/token/refresh"), Map.of("refreshToken", newRefresh), null, null, 401);
    }

    @Test
    void logoutRevokesRefreshToken() throws Exception {
        TestUser user = signUp("leaver");
        call(post("/api/auth/logout"), Map.of("refreshToken", user.refreshToken()), null, null, 204);
        call(post("/api/auth/token/refresh"), Map.of("refreshToken", user.refreshToken()), null, null, 401);
    }

    @Test
    void authenticatorAppMfaFlowWithReplayProtection() throws Exception {
        TestUser user = signUp("careful");
        JsonNode setup = call(post("/api/me/totp/setup"), null, user.bearer(), null, 200);
        byte[] key = new Base32().decode(setup.get("secret").asString());

        call(post("/api/me/totp/enable"), Map.of("code", "000000".equals(currentCode(key)) ? "111111" : "000000"),
                user.bearer(), null, 400);
        String enableCode = currentCode(key);
        call(post("/api/me/totp/enable"), Map.of("code", enableCode), user.bearer(), null, 204);

        call(post("/api/auth/otp/request"), Map.of("email", user.email()), null, null, 202);
        JsonNode step1 = call(post("/api/auth/otp/verify"), Map.of("email", user.email(), "code", otp.lastCodeFor(user.email())),
                null, null, 200);
        assertThat(step1.get("mfaRequired").asBoolean()).isTrue();
        assertThat(step1.has("accessToken")).isFalse();
        String mfaToken = step1.get("mfaToken").asString();

        // Same code again within its 30 s window = replay: refused.
        call(post("/api/auth/mfa/verify"), Map.of("mfaToken", mfaToken, "code", enableCode), null, null, 401);
        clock.advance(Duration.ofSeconds(30));
        JsonNode tokens = call(post("/api/auth/mfa/verify"), Map.of("mfaToken", mfaToken, "code", currentCode(key)),
                null, null, 200);
        assertThat(tokens.get("accessToken").asString()).isNotBlank();
    }

    @Test
    void tamperedOrMissingJwtIsRejected() throws Exception {
        TestUser user = signUp("mallory");
        String[] parts = user.accessToken().split("\\.");
        String forgedPayload = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"00000000-0000-0000-0000-000000000000\",\"iss\":\"fortpay\"}".getBytes());
        call(get("/api/wallet"), null, "Bearer " + parts[0] + "." + forgedPayload + "." + parts[2], null, 401);
        call(get("/api/wallet"), null, null, null, 401);
    }

    private String currentCode(byte[] key) {
        return totp.codeAt(key, clock.instant().getEpochSecond() / TotpGenerator.STEP_SECONDS);
    }
}
