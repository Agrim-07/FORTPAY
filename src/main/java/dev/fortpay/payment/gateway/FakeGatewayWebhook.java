package dev.fortpay.payment.gateway;

import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

import dev.fortpay.payment.GatewayEvent;
import dev.fortpay.payment.WebhookSignature;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/** Receives webhooks from FortPay's fake gateway (dev and tests): signature by WebhookSignature, JSON from part 1. */
@Component
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "fake")
public class FakeGatewayWebhook implements GatewayWebhook {

    private final WebhookSignature signature;
    private final ObjectMapper json;

    public FakeGatewayWebhook(WebhookSignature signature, ObjectMapper json) {
        this.signature = signature;
        this.json = json;
    }

    @Override
    public Provider provider() {
        return Provider.FAKE;
    }

    @Override
    public boolean isAuthentic(HttpHeaders headers, String rawBody) {
        return signature.isValid(headers.getFirst(WebhookSignature.HEADER), rawBody);
    }

    @Override
    public Optional<GatewayEvent> parse(HttpHeaders headers, String rawBody) {
        try {
            return Optional.ofNullable(json.readValue(rawBody, FakeGatewayEvent.class)).flatMap(FakeGatewayWebhook::toEvent);
        } catch (JacksonException | IllegalArgumentException e) {
            return Optional.empty();   // not JSON, wrong shape or missing fields: all treated as "not a valid event"
        }
    }

    private static Optional<GatewayEvent> toEvent(FakeGatewayEvent event) {
        if (event.data() == null || event.type() == null) {
            return Optional.empty();
        }
        GatewayEvent.Type type = switch (event.type()) {
            case FakeGatewayEvent.CAPTURED -> GatewayEvent.Type.CAPTURED;
            case FakeGatewayEvent.FAILED -> GatewayEvent.Type.FAILED;
            default -> GatewayEvent.Type.OTHER;
        };
        return Optional.of(new GatewayEvent(Provider.FAKE, event.id(), type, event.data().orderId(),
                event.data().amountPaise(), OrderRequest.CURRENCY));
    }
}
