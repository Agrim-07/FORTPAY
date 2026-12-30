package dev.fortpay.assistant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.IntegrationTest;

import tools.jackson.databind.JsonNode;

/**
 * Part 7: a payment the assistant prepares is only a draft until the customer confirms it, and confirming goes
 * through the normal transfer. Nobody else can confirm it, it can't be confirmed twice, and it expires.
 */
class DraftFlowTest extends IntegrationTest {

    @Test
    void theAssistantPreparesAndOnlyTheCustomersConfirmationMovesMoney() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 100_000);

        JsonNode reply = ask(asha, "Pay " + ravi.email() + " Rs 250 for lunch");
        assertThat(reply.get("drafts")).hasSize(1);
        String draftId = reply.get("drafts").get(0).get("id").asString();
        assertThat(balance(asha)).isEqualTo(100_000);                      // nothing moved yet

        call(post("/api/assistant/drafts/" + draftId + "/confirm"), null, asha.bearer(), newKey(), 201);
        assertThat(balance(asha)).isEqualTo(75_000);
        assertThat(balance(ravi)).isEqualTo(25_000);
        call(post("/api/assistant/drafts/" + draftId + "/confirm"), null, asha.bearer(), newKey(), 404);   // once only
    }

    @Test
    void twoConfirmsAtTheSameMomentSendOnce() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 100_000);
        String draftId = ask(asha, "Pay " + ravi.email() + " Rs 250").get("drafts").get(0).get("id").asString();

        List<Integer> statuses;
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {   // two taps, two devices, same instant
            Callable<Integer> confirm = () -> mvc.perform(post("/api/assistant/drafts/" + draftId + "/confirm")
                    .header("Authorization", asha.bearer())).andReturn().getResponse().getStatus();
            statuses = new ArrayList<>();
            for (Future<Integer> result : pool.invokeAll(List.of(confirm, confirm))) {
                statuses.add(result.get());
            }
        }
        assertThat(statuses).contains(201);
        assertThat(balance(asha)).isEqualTo(75_000);                       // Rs 250 left once, not twice
        assertThat(balance(ravi)).isEqualTo(25_000);
    }

    @Test
    void someoneElseCannotSeeOrConfirmYourDraft() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        TestUser mallory = signUp("mallory");
        topUp(asha, 100_000);
        String draftId = ask(asha, "Send Rs 100 to " + ravi.email()).get("drafts").get(0).get("id").asString();

        assertThat(call(get("/api/assistant/drafts"), null, mallory.bearer(), null, 200)).isEmpty();
        call(post("/api/assistant/drafts/" + draftId + "/confirm"), null, mallory.bearer(), newKey(), 404);
        assertThat(balance(asha)).isEqualTo(100_000);
    }

    @Test
    void aDraftExpiresAndCanBeCancelled() throws Exception {
        TestUser asha = signUp("asha");
        TestUser ravi = signUp("ravi");
        topUp(asha, 100_000);
        String first = ask(asha, "Pay " + ravi.email() + " Rs 10").get("drafts").get(0).get("id").asString();
        String second = ask(asha, "Pay " + ravi.email() + " Rs 20").get("drafts").get(0).get("id").asString();

        call(post("/api/assistant/drafts/" + second + "/cancel"), null, asha.bearer(), null, 204);
        clock.advance(Duration.ofMinutes(16));                              // fortpay.assistant.draft-lifetime is 15m

        call(post("/api/assistant/drafts/" + first + "/confirm"), null, asha.bearer(), newKey(), 404);
        call(post("/api/assistant/drafts/" + second + "/confirm"), null, asha.bearer(), newKey(), 404);
        assertThat(balance(asha)).isEqualTo(100_000);
    }

    @Test
    void theAssistantNeedsALogin() throws Exception {
        mvc.perform(post("/api/assistant/chat").contentType("application/json").content("{\"question\":\"hi\"}"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isUnauthorized());
    }

    private JsonNode ask(TestUser user, String question) throws Exception {
        return call(post("/api/assistant/chat"), Map.of("question", question), user.bearer(), null, 200);
    }
}
