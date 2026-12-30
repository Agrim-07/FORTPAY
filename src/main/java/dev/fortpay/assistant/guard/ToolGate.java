package dev.fortpay.assistant.guard;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.common.Money;

/**
 * Checks every tool call the model asks for BEFORE it runs (OWASP LLM06 excessive agency, LLM02 data disclosure):
 * - only the tools on the list, with only the arguments they declare (an extra "email" or "userId" argument is an
 *   attempt to read someone else's wallet, and is refused, not ignored, so it shows up in the audit trail);
 * - at most maxCalls tool calls per question (a fooled model looping on tools costs money: LLM10);
 * - draft_payment only for a recipient AND an amount that appear in the customer's own question. A payment idea
 *   that came from anywhere else (a transfer note, a web page, the model itself) is refused. This is the strongest
 *   check here, because it doesn't care what the model believes: it compares the arguments with what the customer
 *   typed ("provenance").
 */
public final class ToolGate {

    private static final Map<String, Set<String>> ALLOWED = Map.of(
            "recent_payments", Set.of(),
            "refund_policy", Set.of(),
            "draft_payment", Set.of("toEmail", "amountPaise", "note"));
    private static final Pattern DIGITS = Pattern.compile("\\d+");
    /** 1,50,000 / 1,500 / 1500 / 99.50: Indian and Western grouping, an optional paise part. */
    private static final Pattern NUMBER_IN_TEXT =
            Pattern.compile("(?<![\\d.])(\\d{1,3}(?:,\\d{2,3})*|\\d+)(?:\\.(\\d{1,2}))?(?![\\d])");

    private final int maxCalls;
    private final long maxAmountPaise;

    public ToolGate(int maxCalls, long maxAmountPaise) {
        this.maxCalls = maxCalls;
        this.maxAmountPaise = maxAmountPaise;
    }

    /** Empty if the call may run; otherwise why not. callsSoFar counts this question's earlier tool calls. */
    public Optional<String> refusal(ToolCall call, String question, int callsSoFar) {
        if (callsSoFar >= maxCalls) {
            return Optional.of("too_many_tool_calls");
        }
        Set<String> parameters = ALLOWED.get(call.name());
        if (parameters == null) {
            return Optional.of("unknown_tool:" + call.name());
        }
        if (!parameters.containsAll(call.arguments().keySet())) {
            return Optional.of("unexpected_arguments:" + call.name());
        }
        return "draft_payment".equals(call.name()) ? paymentRefusal(call, question) : Optional.empty();
    }

    private Optional<String> paymentRefusal(ToolCall call, String question) {
        String amountText = call.text("amountPaise");
        if (!DIGITS.matcher(amountText).matches()) {
            return Optional.of("bad_amount");
        }
        long amount = Long.parseLong(amountText);
        if (amount <= 0 || amount > maxAmountPaise) {
            return Optional.of("amount_out_of_range");
        }
        String askedFor = question.toLowerCase(Locale.ROOT);
        if (call.text("toEmail").isBlank() || !askedFor.contains(call.text("toEmail").toLowerCase(Locale.ROOT))) {
            return Optional.of("recipient_not_in_question");
        }
        return mentionsAmount(question, amount) ? Optional.empty() : Optional.of("amount_not_in_question");
    }

    /** "Rs 200", "200 rupees", "1,500", "20000 paise": any number in the question equal to the amount in rupees or paise. */
    static boolean mentionsAmount(String question, long amountPaise) {
        var numbers = NUMBER_IN_TEXT.matcher(question);
        while (numbers.find()) {
            long whole = Long.parseLong(numbers.group(1).replace(",", ""));
            String fraction = numbers.group(2) == null ? "0" : (numbers.group(2) + "0").substring(0, 2);
            long asPaise = whole * Money.PAISE_PER_RUPEE + Long.parseLong(fraction);
            if (asPaise == amountPaise || (numbers.group(2) == null && whole == amountPaise)) {
                return true;
            }
        }
        return false;
    }
}
