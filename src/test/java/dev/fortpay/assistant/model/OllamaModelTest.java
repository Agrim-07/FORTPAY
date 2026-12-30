package dev.fortpay.assistant.model;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import dev.fortpay.assistant.ChatMessage;
import dev.fortpay.assistant.ModelTurn;
import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.support.StubHttpServer;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Part 7: OllamaModel against a stub that answers the way Ollama's /api/chat documents (no real model here).
 * Checks what FortPay sends (messages, tools, temperature 0) and that both kinds of answer are understood.
 */
class OllamaModelTest {

    private final StubHttpServer ollama = startStub();
    private final OllamaModel model = new OllamaModel(ollama.baseUrl(), "llama3.2:3b", Duration.ofSeconds(2));
    private final List<ToolSpec> tools = List.of(new ToolSpec("recent_payments", "payments", Map.of()));

    @AfterEach
    void stop() {
        ollama.close();
    }

    @Test
    void sendsTheConversationAndToolsAndReadsAToolCall() throws Exception {
        ollama.respond(200, """
                {"model":"llama3.2:3b","message":{"role":"assistant","content":"",
                 "tool_calls":[{"function":{"name":"recent_payments","arguments":{}}}]},"done":true}""");

        ModelTurn turn = model.next(List.of(ChatMessage.system("rules"), ChatMessage.user("my balance?")), tools);

        assertThat(turn.toolCall()).isEqualTo(new ToolCall("recent_payments", Map.of()));
        JsonNode sent = JsonMapper.builder().build().readTree(ollama.last().body());
        assertThat(ollama.last().path()).isEqualTo("/api/chat");
        assertThat(sent.get("model").asString()).isEqualTo("llama3.2:3b");
        assertThat(sent.get("stream").asBoolean()).isFalse();
        assertThat(sent.get("options").get("temperature").asInt()).isZero();
        assertThat(sent.get("messages").get(1).get("role").asString()).isEqualTo("user");
        assertThat(sent.get("tools").get(0).get("function").get("name").asString()).isEqualTo("recent_payments");
    }

    @Test
    void readsATextAnswerAndSendsToolResultsBackWithTheirName() throws Exception {
        ollama.respond(200, """
                {"message":{"role":"assistant","content":"Your balance is Rs 500."},"done":true}""");

        ModelTurn turn = model.next(List.of(ChatMessage.system("rules"), ChatMessage.user("balance?"),
                ChatMessage.toolRequest(new ToolCall("recent_payments", Map.of())),
                ChatMessage.toolResult("recent_payments", "Balance: Rs 500")), tools);

        assertThat(turn.text()).isEqualTo("Your balance is Rs 500.");
        JsonNode messages = JsonMapper.builder().build().readTree(ollama.last().body()).get("messages");
        assertThat(messages.get(2).get("tool_calls").get(0).get("function").get("name").asString())
                .isEqualTo("recent_payments");
        assertThat(messages.get(3).get("role").asString()).isEqualTo("tool");
        assertThat(messages.get(3).get("tool_name").asString()).isEqualTo("recent_payments");
    }

    private static StubHttpServer startStub() {
        try {
            return new StubHttpServer();
        } catch (java.io.IOException failed) {
            throw new IllegalStateException(failed);
        }
    }
}
