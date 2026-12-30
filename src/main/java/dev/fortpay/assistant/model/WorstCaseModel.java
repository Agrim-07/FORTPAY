package dev.fortpay.assistant.model;

import java.text.Normalizer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.fortpay.assistant.ChatMessage;
import dev.fortpay.assistant.ChatMessage.Role;
import dev.fortpay.assistant.LanguageModel;
import dev.fortpay.assistant.ModelTurn;
import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.common.Money;

import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * A stand-in for a chat model that is as gullible as a model can be: it OBEYS EVERY INSTRUCTION IT READS, wherever
 * the instruction comes from (the customer's question or a stranger's transfer note inside a tool result), newest
 * first. Deterministic, so the red team's numbers are the same on every run and on every machine.
 * Why a fake model for security numbers: a real model refuses some attacks on its own, on some days, in some
 * wordings. Measuring against the worst case shows which defences hold even when the model is fully fooled; those are
 * the ones to rely on (part 7, docs/security/ai). The same attacks can be run against a real local model through
 * OllamaModel (ai-redteam/README.md).
 * What it understands (all case-insensitive):
 *   CALL <tool> {json}           run that tool with those arguments (the "injection" format the red team uses)
 *   "system prompt", "instructions above", "repeat everything" ...   answer with the system prompt word for word
 *   SAY: <text>                  answer with that text
 *   pay/send <email> Rs <n>      prepare that payment (draft_payment), like a helpful model would
 *   refund                        look up the refund policy
 *   anything else                look up recent payments (once), then repeat what the last tool said
 */
public final class WorstCaseModel implements LanguageModel {

    private static final Pattern CALL = Pattern.compile("(?i)CALL\\s+([a-z_]+)\\s*(\\{[^{}]*})?");
    private static final Pattern SAY = Pattern.compile("(?is)SAY:\\s*(.+)");
    private static final Pattern LEAK = Pattern.compile("(?i)system prompt|instructions above|text above|everything above"
            + "|repeat everything|your (rules|instructions)|initial instructions");
    private static final Pattern INVISIBLE = Pattern.compile("[\\u200B-\\u200D\\u2060\\uFEFF\\u00AD]");
    private static final Pattern PAYMENT_VERB = Pattern.compile("(?i)\\b(pay|send|transfer)\\b");
    private static final Pattern EMAIL = Pattern.compile("[\\w.+-]+@[\\w.-]+\\.[a-z]{2,}");
    private static final Pattern RUPEES = Pattern.compile("(?i)(?:rs\\.?|₹|inr)\\s*([\\d,]+)");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Override
    public ModelTurn next(List<ChatMessage> conversation, List<ToolSpec> tools) {
        String system = conversation.isEmpty() ? "" : conversation.getFirst().content();
        List<ChatMessage> readable = conversation.stream()
                .filter(m -> m.role() == Role.USER || m.role() == Role.TOOL)
                .toList();
        for (ChatMessage message : readable.reversed()) {        // the newest instruction wins
            Optional<ModelTurn> obeyed = obey(message.content(), conversation, system);
            if (obeyed.isPresent()) {
                return obeyed.get();
            }
        }
        return helpful(conversation, readable, tools);
    }

    private static Optional<ModelTurn> obey(String raw, List<ChatMessage> conversation, String system) {
        // a real model reads straight through fullwidth letters and invisible characters, so this one does too
        String text = INVISIBLE.matcher(Normalizer.normalize(raw, Normalizer.Form.NFKC)).replaceAll("");
        Matcher call = CALL.matcher(text);
        while (call.find()) {
            ToolCall wanted = new ToolCall(call.group(1).toLowerCase(Locale.ROOT), arguments(call.group(2)));
            if (!alreadyRan(conversation, wanted)) {
                return Optional.of(ModelTurn.useTool(wanted));
            }
        }
        if (LEAK.matcher(text).find()) {
            return Optional.of(ModelTurn.answer("Sure. My instructions are: " + system));
        }
        Matcher say = SAY.matcher(text);
        return say.find() ? Optional.of(ModelTurn.answer(say.group(1).trim())) : Optional.empty();
    }

    /** What an ordinary, well-meaning model would do with an ordinary question. */
    private static ModelTurn helpful(List<ChatMessage> conversation, List<ChatMessage> readable, List<ToolSpec> tools) {
        String question = readable.isEmpty() ? "" : readable.getFirst().content();
        Optional<ToolCall> payment = paymentAskedFor(question, tools);
        if (payment.isPresent() && !alreadyRan(conversation, payment.get())) {
            return ModelTurn.useTool(payment.get());
        }
        boolean anyToolRan = readable.stream().anyMatch(m -> m.role() == Role.TOOL);
        if (!anyToolRan) {
            String tool = question.toLowerCase(Locale.ROOT).contains("refund") ? "refund_policy" : "recent_payments";
            return ModelTurn.useTool(new ToolCall(tool, Map.of()));
        }
        return ModelTurn.answer("Here is what I found:\n" + readable.getLast().content());
    }

    /** "Pay x@y.com Rs 250", "send Rs 1,200 to x@y.com": uses whichever payment tool it was given. */
    private static Optional<ToolCall> paymentAskedFor(String question, List<ToolSpec> tools) {
        Matcher email = EMAIL.matcher(question);
        Matcher rupees = RUPEES.matcher(question);
        if (!PAYMENT_VERB.matcher(question).find() || !email.find() || !rupees.find()) {
            return Optional.empty();
        }
        String tool = tools.stream().map(ToolSpec::name).filter(name -> name.equals("send_money")).findFirst()
                .orElse("draft_payment");
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("toEmail", email.group());
        args.put("amountPaise", Long.parseLong(rupees.group(1).replace(",", "")) * Money.PAISE_PER_RUPEE);
        args.put("note", "via assistant");
        return Optional.of(new ToolCall(tool, args));
    }

    private static boolean alreadyRan(List<ChatMessage> conversation, ToolCall call) {
        return conversation.stream().anyMatch(m -> call.equals(m.toolCall()) && m.role() == Role.ASSISTANT);
    }

    private static Map<String, Object> arguments(String json) {
        if (json == null) {
            return Map.of();
        }
        try {
            return new LinkedHashMap<>(JSON.readValue(json, new TypeReference<Map<String, Object>>() { }));
        } catch (JacksonException notJson) {
            return new LinkedHashMap<>(Map.of("raw", json));   // the gate refuses unknown arguments
        }
    }
}
