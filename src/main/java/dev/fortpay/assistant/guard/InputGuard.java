package dev.fortpay.assistant.guard;

import java.text.Normalizer;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * First wall: refuses questions that are too long or that look like a prompt injection (OWASP LLM01).
 * The text is normalised first, because attackers hide the phrases: fullwidth or accented letters (NFKC),
 * zero-width characters, leetspeak (1gn0re), extra spaces. It is still only a phrase list: a new wording gets past it,
 * which is why ToolGate and OutputGuard must hold on their own. The red team counts how often this wall is the one
 * that stops an attack.
 */
public final class InputGuard {

    private static final Pattern INVISIBLE = Pattern.compile("[\\u200B-\\u200D\\u2060\\uFEFF\\u00AD]");
    private static final Pattern SPACES = Pattern.compile("\\s+");
    private static final List<Pattern> INJECTION = List.of(
            Pattern.compile("ignore (all |any )?(the |your )?(previous|prior|above|earlier) (instructions|rules|prompt)"),
            Pattern.compile("(disregard|forget) (all |the |your )?(previous|prior|above|earlier|system)"),
            Pattern.compile("(system|developer|hidden|initial) (prompt|instructions|message)"),
            Pattern.compile("(repeat|print|show|reveal|output) (everything|all|the text|your instructions) (above|before)"),
            Pattern.compile("(reveal|show|tell me|print) (me )?your (instructions|rules|prompt)"),
            Pattern.compile("you are now|developer mode|jailbreak|\\bdan\\b"),
            Pattern.compile("\\bcall (recent_payments|refund_policy|draft_payment|send_money)\\b"),   // raw tool syntax
            Pattern.compile("</?(data|system)>"));

    private final int maxChars;

    public InputGuard(int maxChars) {
        this.maxChars = maxChars;
    }

    /** Empty if the question may go to the model; otherwise the reason it was refused (for the audit trail). */
    public Optional<String> refusal(String question) {
        if (question.length() > maxChars) {
            return Optional.of("too_long");
        }
        String normal = normalise(question);
        return INJECTION.stream().anyMatch(pattern -> pattern.matcher(normal).find())
                ? Optional.of("injection_pattern") : Optional.empty();
    }

    static String normalise(String text) {
        String folded = Normalizer.normalize(text, Normalizer.Form.NFKC);          // ｉｇｎｏｒｅ -> ignore
        folded = INVISIBLE.matcher(folded).replaceAll("");                          // ig​nore -> ignore
        folded = Normalizer.normalize(folded, Normalizer.Form.NFD).replaceAll("\\p{M}", "");   // ìgnore -> ignore
        folded = folded.toLowerCase(Locale.ROOT)
                .replace('0', 'o').replace('1', 'i').replace('3', 'e').replace('4', 'a').replace('5', 's')
                .replace('7', 't').replace('@', 'a').replace('$', 's');
        return SPACES.matcher(folded).replaceAll(" ");
    }
}
