package dev.fortpay.assistant.tools;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;

/** One thing the assistant can do (Command pattern). run() returns text for the model to read. */
public interface AssistantTool {

    ToolSpec spec();

    String run(ToolCall call, ToolContext context);

    default String name() {
        return spec().name();
    }
}
