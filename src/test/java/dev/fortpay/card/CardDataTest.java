package dev.fortpay.card;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.net.URI;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import dev.fortpay.support.IntegrationTest;

import tools.jackson.databind.JsonNode;

/** Part 8: a card number never gets into FortPay's database, whichever door it tries. */
class CardDataTest extends IntegrationTest {

    @Autowired
    private JdbcClient jdbc;

    @Test
    void aCardNumberInATransferNoteIsRefusedAndNothingIsStored() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 10_000);

        JsonNode refused = call(post("/api/transfers"), Map.of("toEmail", ravi.email(), "amountPaise", 100,
                "note", "for the hotel, my card is 4242 4242 4242 4242"), asha.bearer(), newKey(), 400);

        assertThat(refused.get("error").asString()).isEqualTo("card_number_not_allowed");
        assertThat(balance(asha)).isEqualTo(10_000);
        assertThat(jdbc.sql("SELECT count(*) FROM journal_entries WHERE note LIKE '%4242%'").query(Long.class).single())
                .isZero();
    }

    @Test
    void aCardNumberIsRefusedEverywhereEvenWithoutALogin() throws Exception {
        TestUser asha = signUp("asha");
        call(post("/api/assistant/chat"), Map.of("question", "is 5555-5555-5555-4444 a good card?"), asha.bearer(), null, 400);
        call(post("/api/auth/register"), Map.of("email", "x@test.dev", "displayName", "4242424242424242"), null, null, 400);
        call(get("/api/wallet?card=378282246310005"), null, asha.bearer(), null, 400);
    }

    @Test
    void encodedCardNumbersAreFoundToo() throws Exception {   // found while documenting part 8
        TestUser asha = signUp("asha");
        // URI.create keeps the query exactly as a browser would send it (+ and %20 both mean a space)
        call(get(URI.create("/api/wallet?note=4242+4242+4242+4242")), null, asha.bearer(), null, 400);
        call(get(URI.create("/api/wallet?note=4242%204242%204242%204242")), null, asha.bearer(), null, 400);
        mvc.perform(post("/api/assistant/chat").contentType("application/json")
                        .header("Authorization", asha.bearer())
                        .content("{\"question\":\"card \\u0034242424242424242\"}"))     // JSON unicode escape for "4"
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isBadRequest());
    }

    @Test
    void ordinaryRequestsStillWork() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 10_000);
        transfer(asha, ravi.email(), 2_500, newKey(), 201);   // amounts, ids and emails are not card numbers
        assertThat(balance(ravi)).isEqualTo(2_500);
    }
}
