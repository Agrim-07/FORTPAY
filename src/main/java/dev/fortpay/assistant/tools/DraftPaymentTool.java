package dev.fortpay.assistant.tools;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.Times;

/**
 * PREPARES a payment; never sends one. The customer has to confirm the draft in the app
 * (POST /api/assistant/drafts/{id}/confirm), which runs the normal transfer with every limit and the fraud check.
 * This is the answer to "excessive agency" (OWASP LLM06): even a fully fooled model can't move a rupee by itself.
 * ToolGate also checks, before this runs, that the recipient and amount came from the customer's own question.
 */
public final class DraftPaymentTool implements AssistantTool {

    private static final int MAX_NOTE = 140;   // the same limit as a transfer's note (assistant_drafts.note)

    private final DraftRepository drafts;
    private final AuditLog audit;
    private final Clock clock;
    private final Duration lifetime;

    public DraftPaymentTool(DraftRepository drafts, AuditLog audit, Clock clock, Duration lifetime) {
        this.drafts = drafts;
        this.audit = audit;
        this.clock = clock;
        this.lifetime = lifetime;
    }

    @Override
    public ToolSpec spec() {
        return new ToolSpec("draft_payment", "Prepare a payment for the customer to confirm in the app",
                Map.of("toEmail", "recipient's email", "amountPaise", "amount in paise (Rs 1 = 100)", "note", "short note"));
    }

    @Override
    public String run(ToolCall call, ToolContext context) {
        long amount = Long.parseLong(call.text("amountPaise"));
        OffsetDateTime now = Times.now(clock);
        Draft draft = drafts.insert(context.userId(), call.text("toEmail"), amount, note(call), now, now.plus(lifetime));
        audit.record(AuditEvent.ASSISTANT_DRAFT_CREATED, context.userId(), context.ip(),
                "draft=" + draft.id() + " amount=" + amount);
        return "Prepared draft " + draft.id() + ": pay " + draft.toEmail() + " Rs " + RecentPaymentsTool.rupees(amount)
                + ". Nothing has been sent: the customer must confirm it in the app.";
    }

    private static String note(ToolCall call) {
        String note = call.text("note");
        return note.length() > MAX_NOTE ? note.substring(0, MAX_NOTE) : note;
    }
}
