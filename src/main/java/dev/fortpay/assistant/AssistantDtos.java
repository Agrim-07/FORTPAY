package dev.fortpay.assistant;

import java.util.List;

import dev.fortpay.assistant.tools.Draft;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Request and response bodies of /api/assistant (part 7). */
public final class AssistantDtos {

    private AssistantDtos() {
    }

    /** 4,000 characters is the hard JSON limit; the guardrails refuse anything over fortpay.assistant.max-input-chars. */
    public record Question(@NotBlank @Size(max = 4000) String question) {
    }

    /** refused: the guardrails stopped the question or the answer (the text then says so in plain words). */
    public record AssistantReply(String answer, List<Draft> drafts, boolean refused) {
        public AssistantReply {
            drafts = List.copyOf(drafts);
        }
    }
}
