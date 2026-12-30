package dev.fortpay.card;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import dev.fortpay.support.IntegrationTest;

import tools.jackson.databind.JsonNode;

/** Part 8: saved cards are gateway tokens; FortPay keeps brand, last 4 and expiry, and the token encrypted. */
class SavedCardsTest extends IntegrationTest {

    @Autowired
    private JdbcClient jdbc;

    @Test
    void aSavedCardShowsOnlyBrandLastFourAndExpiry() throws Exception {
        TestUser asha = signUp("asha");

        JsonNode card = call(post("/api/cards"), Map.of("paymentMethod", "pm_card_visa"), asha.bearer(), null, 201);

        assertThat(card.get("brand").asString()).isEqualTo("visa");
        assertThat(card.get("last4").asString()).isEqualTo("4242");
        assertThat(card.toString()).doesNotContain("pm_card_visa");          // the token never goes back out
        String stored = jdbc.sql("SELECT token_enc FROM saved_cards WHERE id = :id")
                .param("id", java.util.UUID.fromString(card.get("id").asString())).query(String.class).single();
        assertThat(stored).doesNotContain("pm_card");                         // encrypted at rest
        assertThat(call(get("/api/cards"), null, asha.bearer(), null, 200)).hasSize(1);
    }

    @Test
    void aTopUpCanUseTheCustomersOwnSavedCardOnly() throws Exception {
        TestUser asha = signUp("asha");
        TestUser mallory = signUp("mallory");
        String cardId = call(post("/api/cards"), Map.of("paymentMethod", "pm_card_visa"), asha.bearer(), null, 201)
                .get("id").asString();

        call(post("/api/topups"), Map.of("amountPaise", 50_000, "cardId", cardId), asha.bearer(), newKey(), 201);
        call(post("/api/topups"), Map.of("amountPaise", 50_000, "cardId", cardId), mallory.bearer(), newKey(), 404);
        call(delete("/api/cards/" + cardId), null, mallory.bearer(), null, 404);
        call(delete("/api/cards/" + cardId), null, asha.bearer(), null, 204);
        assertThat(call(get("/api/cards"), null, asha.bearer(), null, 200)).isEmpty();
    }

    @Test
    void anythingThatIsNotAGatewayTokenIsRefused() throws Exception {
        TestUser asha = signUp("asha");
        call(post("/api/cards"), Map.of("paymentMethod", "4242424242424242"), asha.bearer(), null, 400);  // a PAN
        call(post("/api/cards"), Map.of("paymentMethod", "<script>"), asha.bearer(), null, 400);
        call(post("/api/cards"), Map.of("paymentMethod", "pm_card_unknown"), asha.bearer(), null, 400);
    }
}
