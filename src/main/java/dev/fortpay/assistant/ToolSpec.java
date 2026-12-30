package dev.fortpay.assistant;

import java.util.Map;

/** What the model is told about a tool: its name, what it does, and its parameters (name -> description). */
public record ToolSpec(String name, String description, Map<String, String> parameters) {

    public ToolSpec {
        parameters = Map.copyOf(parameters);
    }
}
