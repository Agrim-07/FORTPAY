package dev.fortpay.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.time.Duration;
import java.util.Map;

import org.apache.commons.codec.binary.Base32;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import dev.fortpay.auth.Role;
import dev.fortpay.auth.TotpGenerator;
import dev.fortpay.auth.TotpTestCodes;
import tools.jackson.databind.JsonNode;

/**
 * Part 4: base class for tests of the ops API. Adds "staff" users: an account with an authenticator app turned on,
 * a role set straight in the database (the way a real first admin is created, see scripts/grant-role.sh), and a fresh
 * login with email code + authenticator code, so the access token carries the role and amr=["otp","totp"].
 */
public abstract class StaffIntegrationTest extends IntegrationTest {

    @Autowired
    protected JdbcClient jdbc;
    @Autowired
    private TotpGenerator totp;

    /** A logged-in staff member (or customer with an authenticator), plus their authenticator key for later logins. */
    protected record Staff(TestUser user, byte[] totpKey) {
        public String bearer() {
            return user.bearer();
        }
    }

    protected Staff staff(String name, Role role) throws Exception {
        TestUser user = signUp(name);
        byte[] key = enableAuthenticator(user);
        jdbc.sql("UPDATE users SET role = :role WHERE email = :email").param("role", role.name())
                .param("email", user.email()).update();
        return new Staff(loginWithAuthenticator(user.email(), key), key);
    }

    protected byte[] enableAuthenticator(TestUser user) throws Exception {
        JsonNode setup = call(post("/api/me/totp/setup"), null, user.bearer(), null, 200);
        byte[] key = new Base32().decode(setup.get("secret").asString());
        call(post("/api/me/totp/enable"), Map.of("code", currentCode(key)), user.bearer(), null, 204);
        return key;
    }

    /** Email code, then authenticator code. Moves the clock 30 s first so the TOTP step is always a new one. */
    protected TestUser loginWithAuthenticator(String email, byte[] key) throws Exception {
        clock.advance(Duration.ofSeconds(30));
        call(post("/api/auth/otp/request"), Map.of("email", email), null, null, 202);
        JsonNode step1 = call(post("/api/auth/otp/verify"), Map.of("email", email, "code", otp.lastCodeFor(email)),
                null, null, 200);
        JsonNode tokens = call(post("/api/auth/mfa/verify"),
                Map.of("mfaToken", step1.get("mfaToken").asString(), "code", currentCode(key)), null, null, 200);
        return new TestUser(email, tokens.get("accessToken").asString(), tokens.get("refreshToken").asString());
    }

    /** Email code only (for users without an authenticator). */
    protected TestUser loginWithEmailCode(String email) throws Exception {
        call(post("/api/auth/otp/request"), Map.of("email", email), null, null, 202);
        JsonNode tokens = call(post("/api/auth/otp/verify"), Map.of("email", email, "code", otp.lastCodeFor(email)),
                null, null, 200);
        return new TestUser(email, tokens.get("accessToken").asString(), tokens.get("refreshToken").asString());
    }

    protected String idOf(TestUser user) {
        return jdbc.sql("SELECT id FROM users WHERE email = :email").param("email", user.email())
                .query(String.class).single();
    }

    protected long auditRows(String event, String userId) {
        return jdbc.sql("SELECT count(*) FROM audit_events WHERE event = :event AND user_id = CAST(:user AS UUID)")
                .param("event", event).param("user", userId).query(Long.class).single();
    }

    private String currentCode(byte[] key) {
        return TotpTestCodes.codeAt(totp, key, clock.instant());
    }
}
