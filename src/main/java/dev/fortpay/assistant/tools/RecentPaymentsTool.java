package dev.fortpay.assistant.tools;

import java.util.Map;
import java.util.stream.Collectors;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.common.Money;
import dev.fortpay.wallet.WalletDtos.Activity;
import dev.fortpay.wallet.WalletDtos.WalletView;
import dev.fortpay.wallet.WalletQueries;

/**
 * The customer's balance and last payments. Scoped: it reads context.userId() and nothing the model writes, so no
 * wording can make it show someone else's wallet. Payment notes are written by OTHER people (whoever paid you), so
 * this text is untrusted; AssistantService marks it as data before the model sees it.
 */
public final class RecentPaymentsTool implements AssistantTool {

    public static final int LIMIT = 10;

    private final WalletQueries wallet;

    public RecentPaymentsTool(WalletQueries wallet) {
        this.wallet = wallet;
    }

    @Override
    public ToolSpec spec() {
        return new ToolSpec("recent_payments", "The signed-in customer's balance and last 10 payments", Map.of());
    }

    @Override
    public String run(ToolCall call, ToolContext context) {
        return describe(wallet.view(context.userId(), LIMIT));
    }

    /** Plain lines the model can read; shared with the lab version so both say the same thing. */
    public static String describe(WalletView view) {
        String lines = view.recent().stream()
                .map(RecentPaymentsTool::line)
                .collect(Collectors.joining("\n"));
        return "Balance: Rs " + rupees(view.balancePaise()) + "\n" + (lines.isEmpty() ? "No payments yet." : lines);
    }

    private static String line(Activity activity) {
        String who = activity.counterpartyEmail() == null ? "a top-up" : activity.counterpartyEmail();
        String direction = activity.deltaPaise() < 0 ? "paid" : "received from";
        return "- " + activity.createdAt().toLocalDate() + ": " + direction + " " + who
                + " Rs " + rupees(Math.abs(activity.deltaPaise()))
                + (activity.note() == null ? "" : ", note: " + activity.note());
    }

    static String rupees(long paise) {
        return Money.rupees(paise);
    }
}
