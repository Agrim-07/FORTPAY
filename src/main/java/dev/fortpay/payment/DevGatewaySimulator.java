package dev.fortpay.payment;

import java.time.Clock;
import java.util.Map;
import java.util.UUID;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.CurrentUser;
import dev.fortpay.payment.PaymentIntentRepository.PaymentIntent;
import dev.fortpay.payment.gateway.FakeGatewayEvent;
import dev.fortpay.payment.gateway.Provider;
import jakarta.servlet.http.HttpServletRequest;
import tools.jackson.databind.ObjectMapper;

/**
 * DEV ONLY: pretends to be the payment gateway, so you can finish a top-up without Razorpay/Stripe.
 * It builds the same event JSON a gateway would, signs it with the webhook key and hands it to the
 * real WebhookController, so signature checking and crediting are exercised exactly as in production.
 * @Profile("dev") = this endpoint does not exist in prod (a test checks that). It also needs the fake gateway:
 * with Razorpay or Stripe selected, you pay on their test checkout instead and they send the webhook.
 */
@RestController
@Profile("dev")
@ConditionalOnProperty(name = "fortpay.gateway.provider", havingValue = "fake")
public class DevGatewaySimulator {

    private final TopUpService topUps;
    private final WebhookSignature signature;
    private final WebhookController webhook;
    private final ObjectMapper json;
    private final Clock clock;

    public DevGatewaySimulator(TopUpService topUps, WebhookSignature signature, WebhookController webhook,
            ObjectMapper json, Clock clock) {
        this.topUps = topUps;
        this.signature = signature;
        this.webhook = webhook;
        this.json = json;
        this.clock = clock;
    }

    @PostMapping("/api/dev/gateway/capture/{topUpId}")
    public ResponseEntity<Map<String, String>> capture(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID topUpId,
            HttpServletRequest request) {
        PaymentIntent intent = topUps.get(CurrentUser.id(jwt), topUpId);
        FakeGatewayEvent event = new FakeGatewayEvent("evt_dev_" + UUID.randomUUID(), FakeGatewayEvent.CAPTURED,
                new FakeGatewayEvent.Data(intent.gatewayOrderId(), intent.amountPaise()));
        String body = json.writeValueAsString(event);
        HttpHeaders headers = new HttpHeaders();
        headers.set(WebhookSignature.HEADER, signature.sign(body, clock.instant().getEpochSecond()));
        return webhook.receive(Provider.FAKE.webhookPath(), headers, body, request);
    }
}
