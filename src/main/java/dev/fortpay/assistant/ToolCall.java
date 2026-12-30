package dev.fortpay.assistant;

import java.util.Map;

/** The model asking to run one tool: its name and arguments (JSON object, already parsed). */
public record ToolCall(String name, Map<String, Object> arguments) {

    public ToolCall {
        arguments = arguments == null ? Map.of() : Map.copyOf(arguments);
    }

    /** An argument as text, or "" when it is missing. */
    public String text(String key) {
        Object value = arguments.get(key);
        return value == null ? "" : String.valueOf(value);
    }
}
