package dev.fortpay.payment.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Locale;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.payment.GatewayEvent;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Receives Stripe webhooks.
 * Signature: Stripe-Signature: t=<seconds>,v1=<hex HMAC-SHA256(whsec_... secret, t + "." + raw body)>, the same
 * timestamped scheme as FortPay's fake gateway (TimestampedHmac), so replays older than 5 minutes are refused.
 * Body (the parts we use): {"id":"evt_...","type":"payment_intent.succeeded","livemode":false,
 *   "data":{"object":{"id":"pi_...","amount":50000,"amount_received":50000,"currency":"inr"}}}
 * A live-mode event is refused even with a valid signature: FortPay only ever takes test payments.
 */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "stripe")
public final class StripeWebhook implements GatewayWebhook {   // final: constructor may refuse settings

    public static final String SIGNATURE_HEADER = "Stripe-Signature";

    private final TimestampedHmac scheme;
    private final ObjectMapper json;

    public StripeWebhook(FortPayProperties properties, ObjectMapper json, Clock clock) {
        String webhookSecret = TestModeKeys.requirePresent("fortpay.gateway.stripe.webhook-secret",
                properties.gateway().stripe().webhookSecret());
        // Stripe uses the whole "whsec_..." string as the HMAC key (its UTF-8 bytes, not base64-decoded)
        this.scheme = new TimestampedHmac(webhookSecret.getBytes(StandardCharsets.UTF_8),
                properties.gateway().webhookTolerance(), clock);
        this.json = json;
    }

    @Override
    public Provider provider() {
        return Provider.STRIPE;
    }

    @Override
    public boolean isAuthentic(HttpHeaders headers, String rawBody) {
        return scheme.isValid(headers.getFirst(SIGNATURE_HEADER), rawBody);
    }

    @Override
    public Optional<GatewayEvent> parse(HttpHeaders headers, String rawBody) {
        try {
            JsonNode root = json.readTree(rawBody);
            if (root.path("livemode").asBoolean(false)) {
                return Optional.empty();
            }
            String eventId = root.path("id").asString("");
            JsonNode intent = root.path("data").path("object");
            return Optional.of(switch (root.path("type").asString("")) {
                // amount_received = what was actually paid; that is what we compare with our intent
                case "payment_intent.succeeded" -> paymentEvent(eventId, GatewayEvent.Type.CAPTURED, intent, "amount_received");
                case "payment_intent.payment_failed" -> paymentEvent(eventId, GatewayEvent.Type.FAILED, intent, "amount");
                default -> GatewayEvent.other(Provider.STRIPE, eventId);
            });
        } catch (JacksonException | IllegalArgumentException e) {
            return Optional.empty();   // not JSON or required fields missing
        }
    }

    private static GatewayEvent paymentEvent(String eventId, GatewayEvent.Type type, JsonNode intent, String amountField) {
        return new GatewayEvent(Provider.STRIPE, eventId, type, intent.path("id").asString(""),
                intent.path(amountField).asLong(0), intent.path("currency").asString("").toUpperCase(Locale.ROOT));
    }
}
