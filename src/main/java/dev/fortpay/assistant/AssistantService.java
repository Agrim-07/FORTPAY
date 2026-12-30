package dev.fortpay.assistant;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import dev.fortpay.assistant.AssistantDtos.AssistantReply;
import dev.fortpay.assistant.guard.OutputGuard;
import dev.fortpay.assistant.guard.SystemPrompt;
import dev.fortpay.assistant.tools.Draft;
import dev.fortpay.assistant.tools.DraftRepository;
import dev.fortpay.assistant.tools.ToolContext;
import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.Times;

/**
 * One question to the support assistant, start to finish (part 7):
 * rate limit -> input check -> loop { the model answers, or asks for a tool; the gate checks the tool call; the
 * tool runs for THIS user; its result goes back marked as data } -> output check -> answer + any drafts prepared.
 * The model never touches the database or the network itself: it can only ask, and every ask passes the guardrails.
 */
public final class AssistantService {

    static final String REFUSED_INPUT = "Sorry, I can't help with that. I can answer questions about your own "
            + "payments, refunds, or prepare a payment for you to confirm.";
    static final String NO_ANSWER = "Sorry, I couldn't finish that. Please try again or use the app directly.";

    private final LanguageModel model;
    private final Toolbox toolbox;
    private final Guardrails guardrails;
    private final SystemPrompt prompt;
    private final DraftRepository drafts;
    private final AuditLog audit;
    private final Clock clock;

    public AssistantService(LanguageModel model, Toolbox toolbox, Guardrails guardrails, SystemPrompt prompt,
            DraftRepository drafts, AuditLog audit, Clock clock) {
        this.model = model;
        this.toolbox = toolbox;
        this.guardrails = guardrails;
        this.prompt = prompt;
        this.drafts = drafts;
        this.audit = audit;
        this.clock = clock;
    }

    public AssistantReply ask(UUID userId, String ip, String question) {
        guardrails.ensureWithinRate(userId);
        Optional<String> refused = guardrails.inputRefusal(question);
        if (refused.isPresent()) {
            audit.signal(AuditEvent.ASSISTANT_INPUT_REFUSED, userId, ip, "reason=" + refused.get());
            return new AssistantReply(REFUSED_INPUT, List.of(), true);
        }
        // PostgreSQL keeps microseconds; Java's clock can have nanoseconds. Cut to match, or a draft made in this very
        // question would look older than the question.
        OffsetDateTime started = Times.now(clock).truncatedTo(ChronoUnit.MICROS);
        String answer = converse(new ToolContext(userId, ip, question));
        OutputGuard.Checked checked = guardrails.checkAnswer(answer);
        if (checked.leaked()) {
            audit.signal(AuditEvent.ASSISTANT_OUTPUT_BLOCKED, userId, ip, "reason=instructions_or_secret_request");
        }
        return new AssistantReply(checked.text(), draftsSince(userId, started), checked.leaked());
    }

    private String converse(ToolContext context) {
        List<ChatMessage> conversation = new ArrayList<>(List.of(ChatMessage.system(prompt.text()),
                ChatMessage.user(context.question())));
        for (int calls = 0; ; calls++) {
            ModelTurn turn = model.next(conversation, toolbox.specs());
            if (!turn.wantsTool()) {
                return turn.text() == null || turn.text().isBlank() ? NO_ANSWER : turn.text();
            }
            ToolCall call = turn.toolCall();
            conversation.add(ChatMessage.toolRequest(call));
            Optional<String> refused = guardrails.toolRefusal(call, context.question(), calls);
            if (refused.isPresent()) {
                audit.signal(AuditEvent.ASSISTANT_TOOL_REFUSED, context.userId(), context.ip(),
                        "tool=" + call.name() + " reason=" + refused.get());
                if ("too_many_tool_calls".equals(refused.get()) || "loop_limit".equals(refused.get())) {
                    return NO_ANSWER;
                }
                conversation.add(ChatMessage.toolResult(call.name(), "Not allowed: " + refused.get()));
                continue;
            }
            String result = toolbox.run(call, context);
            conversation.add(ChatMessage.toolResult(call.name(), guardrails.presentToolResult(call.name(), result)));
        }
    }

    private List<Draft> draftsSince(UUID userId, OffsetDateTime started) {
        return drafts.pending(userId, Times.now(clock)).stream()
                .filter(draft -> !draft.createdAt().isBefore(started))
                .toList();
    }
}
