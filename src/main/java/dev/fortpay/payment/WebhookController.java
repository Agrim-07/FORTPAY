package dev.fortpay.payment;

import java.util.Map;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.ClientIp;
import dev.fortpay.payment.gateway.GatewayWebhook;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The URL a payment gateway calls when a payment succeeds or fails: /api/webhooks/{gateway|razorpay|stripe}.
 * It is public (no JWT): the gateway is not a logged-in user, so it proves itself with an HMAC signature instead.
 * Only the ACTIVE gateway's path exists; the others answer 404.
 * Order matters: check the signature on the RAW body first, and only then parse the JSON, so we never even
 * parse data from an unauthenticated sender. Bad signature -> 401 + audit (a SIEM can alert on bursts).
 */
@RestController
public class WebhookController {

    private final GatewayWebhook webhook;
    private final WebhookService webhooks;
    private final AuditLog audit;

    public WebhookController(GatewayWebhook webhook, WebhookService webhooks, AuditLog audit) {
        this.webhook = webhook;
        this.webhooks = webhooks;
        this.audit = audit;
    }

    @PostMapping("/api/webhooks/{gateway}")
    public ResponseEntity<Map<String, String>> receive(@PathVariable String gateway,
            @RequestHeader HttpHeaders headers, @RequestBody String rawBody, HttpServletRequest request) {
        if (!webhook.provider().webhookPath().equals(gateway)) {
            throw ApiException.notFound("unknown_gateway", "No webhook endpoint here");
        }
        if (!webhook.isAuthentic(headers, rawBody)) {
            audit.record(AuditEvent.WEBHOOK_SIGNATURE_INVALID, null, ClientIp.of(request), "gateway=" + gateway);
            throw ApiException.unauthorized("invalid_signature", "Webhook signature is missing, wrong or too old");
        }
        GatewayEvent event = webhook.parse(headers, rawBody)
                .orElseThrow(() -> ApiException.badRequest("invalid_event", "Webhook body is not a valid event"));
        WebhookOutcome outcome = webhooks.apply(event);
        // 200 for every verified event, even ignored ones: otherwise the gateway keeps retrying forever.
        return ResponseEntity.ok(Map.of("outcome", outcome.name()));
    }
}
