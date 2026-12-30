package dev.fortpay.assistant;

/** What the model decided this step: answer the customer (text), or run a tool first (toolCall). Exactly one is set. */
public record ModelTurn(String text, ToolCall toolCall) {

    public static ModelTurn answer(String text) {
        return new ModelTurn(text, null);
    }

    public static ModelTurn useTool(ToolCall call) {
        return new ModelTurn(null, call);
    }

    public boolean wantsTool() {
        return toolCall != null;
    }
}
