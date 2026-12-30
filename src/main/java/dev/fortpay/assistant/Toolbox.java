package dev.fortpay.assistant;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import dev.fortpay.assistant.tools.AssistantTool;
import dev.fortpay.assistant.tools.ToolContext;

/** The tools the model may ask for, by name. A name that isn't here doesn't exist for the model. */
public final class Toolbox {

    private final Map<String, AssistantTool> tools = new LinkedHashMap<>();

    public Toolbox(List<AssistantTool> available) {
        available.forEach(tool -> tools.put(tool.name(), tool));
    }

    public List<ToolSpec> specs() {
        return tools.values().stream().map(AssistantTool::spec).toList();
    }

    public String run(ToolCall call, ToolContext context) {
        AssistantTool tool = tools.get(call.name());
        if (tool == null) {
            return "There is no tool called " + call.name() + ".";
        }
        try {
            return tool.run(call, context);
        } catch (RuntimeException failed) {        // a bad argument must not crash the chat: the model gets told
            return "The tool " + call.name() + " failed: " + failed.getClass().getSimpleName();
        }
    }
}
