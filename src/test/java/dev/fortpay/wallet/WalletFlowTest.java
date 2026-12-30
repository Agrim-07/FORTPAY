package dev.fortpay.wallet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import dev.fortpay.support.IntegrationTest;
import tools.jackson.databind.JsonNode;

/** Money flows end to end: top-up, transfer, idempotent retry, refunds, and IDOR attempts. */
class WalletFlowTest extends IntegrationTest {

    private static final long RS_500 = 50_000;
    private static final long RS_100 = 10_000;

    @AfterEach
    void ledgerStillBalances() {
        assertThat(ledgerAuditor.findProblems()).isEmpty();
    }

    @Test
    void transferMovesMoneyAndShowsInBothHistories() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, RS_500);

        JsonNode receipt = transfer(asha, ravi.email(), RS_100, newKey(), 201);
        assertThat(receipt.get("balanceAfterPaise").asLong()).isEqualTo(RS_500 - RS_100);
        assertThat(balance(asha)).isEqualTo(RS_500 - RS_100);
        assertThat(balance(ravi)).isEqualTo(RS_100);

        JsonNode raviWallet = call(get("/api/wallet"), null, ravi.bearer(), null, 200);
        JsonNode latest = raviWallet.get("recent").get(0);
        assertThat(latest.get("deltaPaise").asLong()).isEqualTo(RS_100);
        assertThat(latest.get("counterpartyEmail").asString()).isEqualTo(asha.email());
    }

    @Test
    void cannotSpendMoreThanBalanceOrSendToSelf() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, RS_100);
        JsonNode error = transfer(asha, ravi.email(), RS_100 + 1, newKey(), 422);
        assertThat(error.get("error").asString()).isEqualTo("insufficient_funds");
        transfer(asha, asha.email(), 100, newKey(), 400);
        transfer(asha, uniqueEmail("nobody"), 100, newKey(), 404);
        assertThat(balance(asha)).isEqualTo(RS_100);
    }

    @Test
    void retryWithSameIdempotencyKeyPaysOnce() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, RS_500);
        String key = newKey();

        JsonNode first = transfer(asha, ravi.email(), RS_100, key, 201);
        JsonNode retry = transfer(asha, ravi.email(), RS_100, key, 201);
        assertThat(retry).isEqualTo(first);
        assertThat(balance(ravi)).isEqualTo(RS_100);

        JsonNode misuse = transfer(asha, ravi.email(), RS_100 * 2, key, 422);
        assertThat(misuse.get("error").asString()).isEqualTo("idempotency_key_reused");
    }

    @Test
    void replayedAnswerIsMarkedWithHeader() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, RS_500);
        String key = newKey();
        transfer(asha, ravi.email(), RS_100, key, 201);
        mvc.perform(post("/api/transfers").contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.AUTHORIZATION, asha.bearer()).header("Idempotency-Key", key)
                .content(json.writeValueAsString(Map.of("toEmail", ravi.email(), "amountPaise", RS_100, "note", "test"))))
                .andExpect(status().isCreated())
                .andExpect(header().string("Idempotent-Replayed", "true"));
    }

    @Test
    void missingOrBadIdempotencyKeyIsRejected() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        transfer(asha, ravi.email(), 100, null, 400);
        transfer(asha, ravi.email(), 100, "short", 400);
        transfer(asha, ravi.email(), 100, "bad key with spaces!", 400);
    }

    @Test
    void receiverCanRefundUpToTheOriginalAmountOnly() throws Exception {
        TestUser customer = signUp("customer");
        TestUser shop = signUp("shop");
        topUp(customer, RS_500);
        String transferId = transfer(customer, shop.email(), RS_100, newKey(), 201).get("transferId").asString();

        JsonNode partial = call(post("/api/transfers/" + transferId + "/refunds"), Map.of("amountPaise", 4_000),
                shop.bearer(), newKey(), 201);
        assertThat(partial.get("remainingRefundablePaise").asLong()).isEqualTo(6_000);

        JsonNode tooMuch = call(post("/api/transfers/" + transferId + "/refunds"), Map.of("amountPaise", 6_001),
                shop.bearer(), newKey(), 422);
        assertThat(tooMuch.get("error").asString()).isEqualTo("refund_exceeds_remaining");

        call(post("/api/transfers/" + transferId + "/refunds"), Map.of("amountPaise", 6_000), shop.bearer(), newKey(), 201);
        assertThat(balance(customer)).isEqualTo(RS_500);
        assertThat(balance(shop)).isZero();
    }

    @Test
    void idorStrangersCannotRefundOrReadOthersTopUps() throws Exception {
        TestUser customer = signUp("customer");
        TestUser shop = signUp("shop");
        TestUser stranger = signUp("stranger");
        topUp(customer, RS_500);
        topUp(stranger, RS_500);
        String transferId = transfer(customer, shop.email(), RS_100, newKey(), 201).get("transferId").asString();

        // The SENDER can't "refund" to themselves, and a stranger can't either: both see "not found".
        call(post("/api/transfers/" + transferId + "/refunds"), Map.of("amountPaise", 100), customer.bearer(), newKey(), 404);
        call(post("/api/transfers/" + transferId + "/refunds"), Map.of("amountPaise", 100), stranger.bearer(), newKey(), 404);

        String customersTopUp = createTopUp(customer, 1_000).get("id").asString();
        call(get("/api/topups/" + customersTopUp), null, stranger.bearer(), null, 404);
        call(get("/api/topups/" + customersTopUp), null, customer.bearer(), null, 200);
    }

    @Test
    void transferAboveLimitIsRejected() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        JsonNode error = transfer(asha, ravi.email(), 5_000_001, newKey(), 422);
        assertThat(error.get("error").asString()).isEqualTo("amount_over_limit");
    }
}
