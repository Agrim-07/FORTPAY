package dev.fortpay.assistant;

import java.util.Map;

/**
 * One message in the conversation the model sees.
 * SYSTEM: our instructions. USER: what the customer typed. ASSISTANT: what the model said, or the tool it asked for
 * (toolCall). TOOL: what a tool returned. Only SYSTEM is ours; USER and TOOL text may come from anyone (a TOOL result
 * can hold a stranger's transfer note), which is why the guardrails never trust the model to obey SYSTEM.
 */
public record ChatMessage(Role role, String content, ToolCall toolCall) {

    public enum Role { SYSTEM, USER, ASSISTANT, TOOL }

    public static ChatMessage system(String text) {
        return new ChatMessage(Role.SYSTEM, text, null);
    }

    public static ChatMessage user(String text) {
        return new ChatMessage(Role.USER, text, null);
    }

    public static ChatMessage toolRequest(ToolCall call) {
        return new ChatMessage(Role.ASSISTANT, "", call);
    }

    public static ChatMessage toolResult(String toolName, String text) {
        return new ChatMessage(Role.TOOL, text, new ToolCall(toolName, Map.of()));
    }
}
