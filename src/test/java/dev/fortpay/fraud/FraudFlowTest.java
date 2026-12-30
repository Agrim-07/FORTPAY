package dev.fortpay.fraud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;

import dev.fortpay.auth.TotpGenerator;
import dev.fortpay.auth.TotpTestCodes;
import dev.fortpay.support.StaffIntegrationTest;
import tools.jackson.databind.JsonNode;

/**
 * Part 5 (closes ISSUE-002, tabletop TT-01 finding 1): the fraud check over real HTTP and a real database, with the
 * rules on and no risk model (the model's part is covered by FraudEngineTest and HttpRiskScorerTest).
 */
@TestPropertySource(properties = "fortpay.fraud.enabled=true")
class FraudFlowTest extends StaffIntegrationTest {

    private static final long RS_500 = 50_000;
    private static final long RS_3000 = 300_000;
    private static final String PHONE = "device-phone-1";

    @Autowired
    private TotpGenerator totpGenerator;

    @Test
    void smallPaymentsToANewRecipientGoStraightThrough() throws Exception {
        TestUser sender = signUp("small");
        TestUser friend = signUp("friend");
        topUp(sender, 100_000);
        send(sender, friend.email(), RS_500, newKey(), PHONE, null, 201);
    }

    @Test
    void aBigFirstPaymentFromAUserWithoutAnAuthenticatorIsHeldAndNothingMoves() throws Exception {
        TestUser sender = signUp("noauth");
        TestUser stranger = signUp("stranger");
        topUp(sender, 1_000_000);
        JsonNode held = send(sender, stranger.email(), RS_3000, newKey(), PHONE, null, 403);
        assertThat(held.get("error").asString()).isEqualTo("authenticator_required");
        assertThat(held.toString()).doesNotContain("new_recipient").doesNotContain("score");   // no hints for fraudsters
        assertThat(balance(stranger)).isZero();
        assertThat(auditRows("FRAUD_CHALLENGED", idOf(sender))).isEqualTo(1);
    }

    @Test
    void aSettledAuthenticatorCodeReleasesTheHeldPaymentAndTheDeviceBecomesKnown() throws Exception {
        TestUser sender = signUp("careful");
        byte[] key = enableAuthenticator(sender);
        clock.advance(Duration.ofHours(25));                                   // authenticator now older than a day
        TestUser fresh = loginWithAuthenticator(sender.email(), key);
        TestUser shop = signUp("shop");
        topUp(fresh, 1_000_000);

        String paymentKey = newKey();
        assertThat(send(fresh, shop.email(), RS_3000, paymentKey, PHONE, null, 403).get("error").asString())
                .isEqualTo("step_up_required");
        assertThat(send(fresh, shop.email(), RS_3000, paymentKey, PHONE, wrong(key), 403).get("error").asString())
                .isEqualTo("step_up_failed");
        clock.advance(Duration.ofSeconds(30));
        send(fresh, shop.email(), RS_3000, paymentKey, PHONE, code(key), 201);
        assertThat(balance(shop)).isEqualTo(RS_3000);

        // the retry of the finished payment gets the stored answer without a second code
        send(fresh, shop.email(), RS_3000, paymentKey, PHONE, null, 201);
        // same device, same (now known) recipient: no step-up the second time
        send(fresh, shop.email(), RS_3000, newKey(), PHONE, null, 201);
        String id = idOf(sender);
        assertThat(auditRows("STEP_UP_PASSED", id)).isEqualTo(1);
        assertThat(auditRows("STEP_UP_FAILED", id)).isEqualTo(1);
        assertThat(auditRows("TRANSFER_SENT", id)).isEqualTo(2);
    }

    @Test
    void anAuthenticatorEnrolledMinutesAgoCantApproveAHeldPayment() throws Exception {
        TestUser thief = signUp("thief");          // stands for an attacker inside someone's session
        byte[] key = enableAuthenticator(thief);
        TestUser mule = signUp("mule");
        topUp(thief, 1_000_000);
        clock.advance(Duration.ofSeconds(30));
        JsonNode held = send(thief, mule.email(), RS_3000, newKey(), null, code(key), 403);
        assertThat(held.get("error").asString()).isEqualTo("authenticator_required");
    }

    @Test
    void manySmallPaymentsInAnHourAreHeldThenRefused() throws Exception {
        TestUser sender = signUp("burst");
        TestUser friend = signUp("burstfriend");
        topUp(sender, 1_000_000);
        for (int i = 1; i <= 5; i++) {
            send(sender, friend.email(), 1_000, newKey(), PHONE, null, 201);
        }
        assertThat(send(sender, friend.email(), 1_000, newKey(), PHONE, null, 403).get("error").asString())
                .isEqualTo("authenticator_required");
        assertThat(balance(friend)).isEqualTo(5_000);
        assertThat(auditRows("FRAUD_CHALLENGED", idOf(sender))).isEqualTo(1);
    }

    @Test
    void theDailyLimitRefusesEvenWithAValidAuthenticatorCode() throws Exception {
        TestUser sender = signUp("bigspender");
        byte[] key = enableAuthenticator(sender);
        clock.advance(Duration.ofHours(25));
        TestUser fresh = loginWithAuthenticator(sender.email(), key);
        TestUser landlord = signUp("landlord");
        topUp(fresh, 10_000_000);
        topUp(fresh, 10_000_000);
        clock.advance(Duration.ofSeconds(30));
        send(fresh, landlord.email(), 4_000_000, newKey(), PHONE, code(key), 201);
        clock.advance(Duration.ofSeconds(30));
        send(fresh, landlord.email(), 4_000_000, newKey(), PHONE, code(key), 201);
        clock.advance(Duration.ofSeconds(30));
        JsonNode refused = send(fresh, landlord.email(), 4_000_000, newKey(), PHONE, code(key), 403);
        assertThat(refused.get("error").asString()).isEqualTo("transfer_blocked");
        assertThat(auditRows("FRAUD_BLOCKED", idOf(sender))).isEqualTo(1);
    }

    /** BlockHold: found by fraud-model/e2e.py, where the attacker split the refused amount into small payments. */
    @Test
    void afterARefusalEvenASmallPaymentToAKnownRecipientNeedsACode() throws Exception {
        TestUser sender = signUp("split");
        byte[] key = enableAuthenticator(sender);
        clock.advance(Duration.ofHours(25));
        TestUser fresh = loginWithAuthenticator(sender.email(), key);
        TestUser friend = signUp("splitfriend");
        topUp(fresh, 10_000_000);
        topUp(fresh, 10_000_000);
        for (int i = 0; i < 2; i++) {
            clock.advance(Duration.ofSeconds(30));
            send(fresh, friend.email(), 4_000_000, newKey(), PHONE, code(key), 201);
        }
        send(fresh, friend.email(), 4_000_000, newKey(), PHONE, null, 403);                     // over the daily cap
        JsonNode held = send(fresh, friend.email(), 1_000, newKey(), PHONE, null, 403);
        assertThat(held.get("error").asString()).isEqualTo("step_up_required");
        clock.advance(Duration.ofSeconds(30));
        send(fresh, friend.email(), 1_000, newKey(), PHONE, code(key), 201);                  // the owner can still pay
    }

    private JsonNode send(TestUser from, String to, long paise, String key, String device, String stepUp, int expected)
            throws Exception {
        var request = post("/api/transfers").contentType(MediaType.APPLICATION_JSON)
                .header("Authorization", from.bearer()).header("Idempotency-Key", key)
                .content(json.writeValueAsString(Map.of("toEmail", to, "amountPaise", paise, "note", "test")));
        if (device != null) {
            request.header("X-Device-Id", device);
        }
        if (stepUp != null) {
            request.header("X-Step-Up-Code", stepUp);
        }
        MvcResult result = mvc.perform(request).andExpect(status().is(expected)).andReturn();
        return json.readTree(result.getResponse().getContentAsString());
    }

    private String code(byte[] key) {
        return TotpTestCodes.codeAt(totpGenerator, key, clock.instant());
    }

    private String wrong(byte[] key) {
        return "000000".equals(code(key)) ? "111111" : "000000";
    }
}
