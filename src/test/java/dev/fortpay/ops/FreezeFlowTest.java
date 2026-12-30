package dev.fortpay.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;

import dev.fortpay.auth.Role;
import dev.fortpay.support.StaffIntegrationTest;
import tools.jackson.databind.JsonNode;

/**
 * Part 4: playbook PB-01 (account takeover), step 2 "contain": freeze the account. Checks that a freeze ends the
 * attacker's sessions at once, stops new logins and money moves, is audited with who did it, and can be undone.
 */
class FreezeFlowTest extends StaffIntegrationTest {

    @Test
    void freezingEndsSessionsBlocksLoginAndIsAudited() throws Exception {
        Staff admin = staff("responder", Role.ADMIN);
        TestUser victim = signUp("victim");
        String victimId = idOf(victim);

        JsonNode frozen = call(post("/api/ops/users/" + victimId + "/freeze"), Map.of("reason", "ATO suspected, INC-7"),
                admin.bearer(), null, 200);
        assertThat(frozen.get("frozenReason").asString()).isEqualTo("ATO suspected, INC-7");

        call(get("/api/wallet"), null, victim.bearer(), null, 401);                      // the stolen session is dead
        call(post("/api/auth/token/refresh"), Map.of("refreshToken", victim.refreshToken()), null, null, 401);
        call(post("/api/auth/otp/request"), Map.of("email", victim.email()), null, null, 202);
        JsonNode refused = call(post("/api/auth/otp/verify"),
                Map.of("email", victim.email(), "code", otp.lastCodeFor(victim.email())), null, null, 403);
        assertThat(refused.get("error").asString()).isEqualTo("account_frozen");

        assertThat(auditRows("ACCOUNT_FROZEN", victimId)).isEqualTo(1);
        assertThat(auditRows("LOGIN_BLOCKED_FROZEN", victimId)).isEqualTo(1);
        String detail = jdbc.sql("SELECT detail FROM audit_events WHERE event = 'ACCOUNT_FROZEN' AND user_id = CAST(:u AS UUID)")
                .param("u", victimId).query(String.class).single();
        assertThat(detail).contains("by=" + idOf(admin.user())).contains("reason=ATO suspected");
    }

    @Test
    void freezingTwiceWritesOneAuditRowAndUnfreezingRestoresTheAccount() throws Exception {
        Staff admin = staff("responder2", Role.ADMIN);
        TestUser victim = signUp("victim2");
        String victimId = idOf(victim);
        call(post("/api/ops/users/" + victimId + "/freeze"), Map.of("reason", "first"), admin.bearer(), null, 200);
        call(post("/api/ops/users/" + victimId + "/freeze"), Map.of("reason", "second click"), admin.bearer(), null, 200);
        assertThat(auditRows("ACCOUNT_FROZEN", victimId)).isEqualTo(1);

        call(post("/api/ops/users/" + victimId + "/unfreeze"), null, admin.bearer(), null, 200);
        TestUser back = loginWithEmailCode(victim.email());
        call(get("/api/wallet"), null, back.bearer(), null, 200);
        assertThat(auditRows("ACCOUNT_UNFROZEN", victimId)).isEqualTo(1);
    }

    @Test
    void aFrozenAccountCantMoveMoneyEvenWithAValidToken() throws Exception {
        TestUser sender = signUp("sender");
        TestUser receiver = signUp("receiver");
        topUp(sender, 10_000);
        // freeze in the database WITHOUT ending sessions, to test the second wall (AccountGuard) on its own
        jdbc.sql("UPDATE users SET frozen_at = now(), frozen_reason = 'test' WHERE email = :e")
                .param("e", sender.email()).update();
        JsonNode refused = transfer(sender, receiver.email(), 1_000, newKey(), 403);
        assertThat(refused.get("error").asString()).isEqualTo("account_frozen");
        call(post("/api/topups"), Map.of("amountPaise", 500), sender.bearer(), newKey(), 403);
        assertThat(balance(receiver)).isZero();
        assertThat(auditRows("MONEY_BLOCKED_FROZEN", idOf(sender))).isEqualTo(2);
    }

    @Test
    void revokingSessionsLogsTheUserOutEverywhere() throws Exception {
        Staff admin = staff("responder3", Role.ADMIN);
        TestUser phone = signUp("twodevices");
        TestUser laptop = loginWithEmailCode(phone.email());
        JsonNode revoked = call(post("/api/ops/users/" + idOf(phone) + "/sessions/revoke"), null, admin.bearer(), null, 200);
        assertThat(revoked.get("tokensRevoked").asInt()).isEqualTo(2);
        call(get("/api/wallet"), null, phone.bearer(), null, 401);
        call(get("/api/wallet"), null, laptop.bearer(), null, 401);
    }
}
