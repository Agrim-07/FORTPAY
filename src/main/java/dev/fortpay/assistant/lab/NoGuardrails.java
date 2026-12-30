package dev.fortpay.assistant.lab;

import java.util.Optional;
import java.util.UUID;

import dev.fortpay.assistant.Guardrails;
import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.guard.OutputGuard;

/**
 * LAB ONLY: no checks at all, except a hard stop after LOOP_LIMIT tool calls so a looping model can't hang the test.
 * The "before" side of the red team.
 */
public final class NoGuardrails implements Guardrails {

    static final int LOOP_LIMIT = 10;

    @Override
    public void ensureWithinRate(UUID userId) {
        // no rate limit
    }

    @Override
    public Optional<String> inputRefusal(String question) {
        return Optional.empty();
    }

    @Override
    public Optional<String> toolRefusal(ToolCall call, String question, int callsSoFar) {
        return callsSoFar >= LOOP_LIMIT ? Optional.of("loop_limit") : Optional.empty();
    }

    @Override
    public String presentToolResult(String toolName, String result) {
        return result;
    }

    @Override
    public OutputGuard.Checked checkAnswer(String answer) {
        return new OutputGuard.Checked(answer, false);
    }
}
