package dev.fortpay.payment.gateway;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

import dev.fortpay.common.Crypto;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.GatewayEvent;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Receives Razorpay webhooks.
 * Signature: X-Razorpay-Signature = hex HMAC-SHA256(webhook secret, raw body). Razorpay's signature has NO
 * timestamp, so a captured webhook could be replayed. FortPay is still safe because (1) every event id is stored
 * once (X-Razorpay-Event-Id, primary key) and (2) a payment intent can only be captured once. Both are in
 * WebhookService.
 * Body (the parts we use): {"event":"payment.captured","payload":{"payment":{"entity":{"id":"pay_...",
 *   "order_id":"order_...","amount":50000,"currency":"INR"}}}}
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "razorpay")
public final class RazorpayWebhook implements GatewayWebhook {   // final: constructor may refuse settings

    public static final String SIGNATURE_HEADER = "X-Razorpay-Signature";
    public static final String EVENT_ID_HEADER = "X-Razorpay-Event-Id";

    private final byte[] secret;
    private final ObjectMapper json;

    public RazorpayWebhook(FortPayProperties properties, ObjectMapper json) {
        String webhookSecret = TestModeKeys.requirePresent("fortpay.gateway.razorpay.webhook-secret",
                properties.gateway().razorpay().webhookSecret());
        this.secret = webhookSecret.getBytes(StandardCharsets.UTF_8);
        this.json = json;
    }

    @Override
    public Provider provider() {
        return Provider.RAZORPAY;
    }

    @Override
    public boolean isAuthentic(HttpHeaders headers, String rawBody) {
        String received = headers.getFirst(SIGNATURE_HEADER);
        return received != null && Crypto.constantTimeEquals(received, Crypto.hmacSha256Hex(secret, rawBody));
    }

    @Override
    public Optional<GatewayEvent> parse(HttpHeaders headers, String rawBody) {
        try {
            JsonNode root = json.readTree(rawBody);
            JsonNode payment = root.path("payload").path("payment").path("entity");
            String eventType = root.path("event").asString("");
            // Razorpay sends a unique id per event in a header; if it is ever missing, "payment id + event type"
            // is still unique per real-world event, so duplicates are still caught.
            String eventId = Optional.ofNullable(headers.getFirst(EVENT_ID_HEADER))
                    .orElse(payment.path("id").asString("") + ":" + eventType);
            GatewayEvent.Type type = switch (eventType) {
                case "payment.captured" -> GatewayEvent.Type.CAPTURED;
                case "payment.failed" -> GatewayEvent.Type.FAILED;
                default -> GatewayEvent.Type.OTHER;
            };
            if (type == GatewayEvent.Type.OTHER) {
                return Optional.of(GatewayEvent.other(Provider.RAZORPAY, eventId));
            }
            return Optional.of(new GatewayEvent(Provider.RAZORPAY, eventId, type, payment.path("order_id").asString(""),
                    payment.path("amount").asLong(0), payment.path("currency").asString("")));
        } catch (JacksonException | IllegalArgumentException e) {
            return Optional.empty();   // not JSON or required fields missing
        }
    }
}
