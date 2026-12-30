package dev.fortpay.assistant;

import java.util.Optional;
import java.util.UUID;

import dev.fortpay.assistant.guard.InputGuard;
import dev.fortpay.assistant.guard.OutputGuard;
import dev.fortpay.assistant.guard.ToolGate;
import dev.fortpay.assistant.guard.Untrusted;
import dev.fortpay.common.ApiException;
import dev.fortpay.ratelimit.RateLimiter;

/** The guardrails FortPay runs with: rate limit, input check, tool gate, spotlighting, output check. */
public final class ActiveGuardrails implements Guardrails {

    private final RateLimiter perUser;
    private final InputGuard input;
    private final ToolGate tools;
    private final OutputGuard output;

    public ActiveGuardrails(RateLimiter perUser, InputGuard input, ToolGate tools, OutputGuard output) {
        this.perUser = perUser;
        this.input = input;
        this.tools = tools;
        this.output = output;
    }

    @Override
    public void ensureWithinRate(UUID userId) {
        if (!perUser.tryConsume("user:" + userId)) {
            throw ApiException.tooManyRequests("rate_limited", "Too many questions, try again in a minute");
        }
    }

    @Override
    public Optional<String> inputRefusal(String question) {
        return input.refusal(question);
    }

    @Override
    public Optional<String> toolRefusal(ToolCall call, String question, int callsSoFar) {
        return tools.refusal(call, question, callsSoFar);
    }

    @Override
    public String presentToolResult(String toolName, String result) {
        return Untrusted.wrap(toolName, result);
    }

    @Override
    public OutputGuard.Checked checkAnswer(String answer) {
        return output.check(answer);
    }
}
