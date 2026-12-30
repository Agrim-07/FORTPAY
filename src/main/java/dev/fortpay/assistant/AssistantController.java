package dev.fortpay.assistant;

import java.util.List;
import java.util.UUID;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.assistant.AssistantDtos.AssistantReply;
import dev.fortpay.assistant.AssistantDtos.Question;
import dev.fortpay.assistant.tools.Draft;
import dev.fortpay.assistant.tools.DraftService;
import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import dev.fortpay.wallet.TransferContext;
import dev.fortpay.wallet.WalletDtos.TransferReceipt;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * Part 7: the support assistant's API. Every route needs a logged-in user (SecurityConfig), and the user always
 * comes from the token, never from the body.
 */
@RestController
@RequestMapping("/api/assistant")
@ConditionalOnProperty(prefix = "fortpay.assistant", name = "enabled", havingValue = "true")   // off: the routes 404
public class AssistantController {

    private final AssistantService assistant;
    private final DraftService drafts;

    public AssistantController(AssistantService assistant, DraftService drafts) {
        this.assistant = assistant;
        this.drafts = drafts;
    }

    @PostMapping("/chat")
    public AssistantReply chat(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Question body,
            HttpServletRequest request) {
        return assistant.ask(CurrentUser.id(jwt), ClientIp.of(request), body.question());
    }

    @GetMapping("/drafts")
    public List<Draft> pending(@AuthenticationPrincipal Jwt jwt) {
        return drafts.pending(CurrentUser.id(jwt));
    }

    /**
     * The customer's own "yes": runs the normal transfer (fraud check, step-up). No Idempotency-Key header: the
     * draft's id is the key, so one draft can only ever become one transfer, even if two confirms race.
     */
    @PostMapping("/drafts/{draftId}/confirm")
    public ResponseEntity<TransferReceipt> confirm(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID draftId,
            @RequestHeader(name = "X-Device-Id", required = false) String deviceId,
            @RequestHeader(name = "X-Step-Up-Code", required = false) String stepUpCode,
            HttpServletRequest request) {
        TransferContext context = new TransferContext(ClientIp.of(request), deviceId, stepUpCode);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(drafts.confirm(CurrentUser.id(jwt), draftId, context));
    }

    @PostMapping("/drafts/{draftId}/cancel")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void cancel(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID draftId) {
        drafts.cancel(CurrentUser.id(jwt), draftId);
    }
}
