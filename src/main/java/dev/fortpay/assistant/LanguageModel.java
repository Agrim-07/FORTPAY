package dev.fortpay.assistant;

import java.util.List;

/**
 * Any chat model FortPay can use (Strategy pattern): the built-in WorstCaseModel for tests and the red team, or a
 * local model through OllamaModel. AssistantService depends only on this interface (Dependency Inversion), so the
 * guardrails are the same whatever model sits behind it.
 */
public interface LanguageModel {

    ModelTurn next(List<ChatMessage> conversation, List<ToolSpec> tools);
}
