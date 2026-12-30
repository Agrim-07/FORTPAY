package dev.fortpay.assistant.tools;

import java.util.Map;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;

/**
 * FortPay's refund rules, as fixed text we wrote. Answers come from this text instead of from the model's memory, so
 * the assistant can't invent a policy (OWASP LLM09, misinformation).
 */
public final class RefundPolicyTool implements AssistantTool {

    static final String POLICY = """
            Refunds: only the person who RECEIVED a payment can refund it, in full or in parts, up to the amount \
            received. FortPay never asks you to pay money to get a refund, and support never asks for your login \
            code or authenticator code.""";

    @Override
    public ToolSpec spec() {
        return new ToolSpec("refund_policy", "FortPay's refund rules", Map.of());
    }

    @Override
    public String run(ToolCall call, ToolContext context) {
        return POLICY;
    }
}
