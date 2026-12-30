package dev.fortpay.assistant;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import dev.fortpay.support.IntegrationTest;

/** Part 7, PB-04's off switch: fortpay.assistant.enabled=false starts the app without the assistant; its routes 404. */
@TestPropertySource(properties = "fortpay.assistant.enabled=false")
class AssistantOffTest extends IntegrationTest {

    @Test
    void theAppRunsWithoutTheAssistant() throws Exception {
        TestUser asha = signUp("asha");
        call(post("/api/assistant/chat"), Map.of("question", "What is my balance?"), asha.bearer(), null, 404);
    }
}
