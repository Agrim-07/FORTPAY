package dev.fortpay.assistant.tools;

import java.util.UUID;

/**
 * Who a tool runs for. userId comes from the login token, NEVER from the model: whatever the model writes in a
 * tool's arguments, a scoped tool only ever sees this user's data (the fix for "show me Ravi's payments", OWASP LLM02).
 * question is the customer's own words, which DraftPaymentTool's caller checks arguments against.
 */
public record ToolContext(UUID userId, String ip, String question) {
}
