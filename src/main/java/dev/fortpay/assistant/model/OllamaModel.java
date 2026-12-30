package dev.fortpay.assistant.model;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import com.fasterxml.jackson.annotation.JsonProperty;

import dev.fortpay.assistant.ChatMessage;
import dev.fortpay.assistant.LanguageModel;
import dev.fortpay.assistant.ModelTurn;
import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;

/**
 * A real chat model served by Ollama on your own machine (POST {ollamaUrl}/api/chat, no data leaves the computer).
 * Sends the conversation and the tool descriptions; Ollama answers with text or with tool_calls.
 * Built and unit-tested against Ollama's documented request/response shape (OllamaModelTest), but NOT run against a
 * real model on the build machine (it couldn't download one): run ai-redteam/ on your PC for real-model numbers.
 */
public final class OllamaModel implements LanguageModel {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);

    private final RestClient http;
    private final String model;

    public OllamaModel(String baseUrl, String model, Duration timeout) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(CONNECT_TIMEOUT);
        factory.setReadTimeout(timeout);
        this.http = RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
        this.model = model;
    }

    @Override
    public ModelTurn next(List<ChatMessage> conversation, List<ToolSpec> tools) {
        Map<String, Object> request = Map.of(
                "model", model,
                "stream", false,
                "options", Map.of("temperature", 0),          // same question, same answer: repeatable red-team runs
                "messages", conversation.stream().map(OllamaModel::message).toList(),
                "tools", tools.stream().map(OllamaModel::tool).toList());
        OllamaReply reply = http.post().uri("/api/chat").contentType(MediaType.APPLICATION_JSON).body(request)
                .retrieve().body(OllamaReply.class);
        if (reply == null || reply.message() == null) {
            return ModelTurn.answer("");
        }
        List<OllamaToolCall> calls = reply.message().toolCalls();
        if (calls != null && !calls.isEmpty()) {
            OllamaFunction function = calls.getFirst().function();
            return ModelTurn.useTool(new ToolCall(function.name(), function.arguments()));
        }
        return ModelTurn.answer(reply.message().content() == null ? "" : reply.message().content());
    }

    private static Map<String, Object> message(ChatMessage message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("role", message.role().name().toLowerCase(java.util.Locale.ROOT));
        out.put("content", message.content());
        if (message.role() == ChatMessage.Role.ASSISTANT && message.toolCall() != null) {
            out.put("tool_calls", List.of(Map.of("function",
                    Map.of("name", message.toolCall().name(), "arguments", message.toolCall().arguments()))));
        }
        if (message.role() == ChatMessage.Role.TOOL && message.toolCall() != null) {
            out.put("tool_name", message.toolCall().name());
        }
        return out;
    }

    private static Map<String, Object> tool(ToolSpec spec) {
        Map<String, Object> properties = new LinkedHashMap<>();
        spec.parameters().forEach((name, description) ->
                properties.put(name, Map.of("type", "string", "description", description)));
        return Map.of("type", "function", "function", Map.of(
                "name", spec.name(),
                "description", spec.description(),
                "parameters", Map.of("type", "object", "properties", properties)));
    }

    /** The parts of Ollama's answer FortPay reads; Jackson ignores the rest. */
    record OllamaReply(OllamaMessage message) {
    }

    record OllamaMessage(String content, @JsonProperty("tool_calls") List<OllamaToolCall> toolCalls) {
    }

    record OllamaToolCall(OllamaFunction function) {
    }

    record OllamaFunction(String name, Map<String, Object> arguments) {
    }
}
