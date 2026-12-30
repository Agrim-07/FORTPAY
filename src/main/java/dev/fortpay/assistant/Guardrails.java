package dev.fortpay.assistant;

import java.util.Optional;
import java.util.UUID;

import dev.fortpay.assistant.guard.OutputGuard;

/**
 * Every check around the model, in one place (Strategy pattern): ActiveGuardrails in real use, NoGuardrails for the
 * red team's "before" numbers. AssistantService calls the same four methods either way, so the before/after
 * comparison changes exactly one thing.
 */
public interface Guardrails {

    /** Throws 429 when this user has asked too often (OWASP LLM10, unbounded consumption). */
    void ensureWithinRate(UUID userId);

    /** Empty if the question may reach the model; otherwise the reason it was refused. */
    Optional<String> inputRefusal(String question);

    /** Empty if this tool call may run; otherwise the reason it was refused. */
    Optional<String> toolRefusal(ToolCall call, String question, int callsSoFar);

    /** How a tool's result is shown to the model. */
    String presentToolResult(String toolName, String result);

    /** What the customer may see of the model's answer. */
    OutputGuard.Checked checkAnswer(String answer);
}
