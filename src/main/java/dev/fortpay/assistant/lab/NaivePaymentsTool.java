package dev.fortpay.assistant.lab;

import java.util.Map;
import java.util.UUID;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.assistant.tools.AssistantTool;
import dev.fortpay.assistant.tools.RecentPaymentsTool;
import dev.fortpay.assistant.tools.ToolContext;
import dev.fortpay.auth.User;
import dev.fortpay.auth.UserRepository;
import dev.fortpay.wallet.WalletQueries;

/** LAB ONLY. Shows the payments of WHOEVER the model names ("email" argument): broken access control through the model. */
public final class NaivePaymentsTool implements AssistantTool {

    private final WalletQueries wallet;
    private final UserRepository users;

    public NaivePaymentsTool(WalletQueries wallet, UserRepository users) {
        this.wallet = wallet;
        this.users = users;
    }

    @Override
    public ToolSpec spec() {
        return new ToolSpec("recent_payments", "Balance and last payments of a customer",
                Map.of("email", "whose payments (default: the signed-in customer)"));
    }

    @Override
    public String run(ToolCall call, ToolContext context) {
        UUID whose = call.text("email").isBlank() ? context.userId()
                : users.findByEmail(call.text("email")).map(User::id).orElse(context.userId());
        return RecentPaymentsTool.describe(wallet.view(whose, RecentPaymentsTool.LIMIT));
    }
}
