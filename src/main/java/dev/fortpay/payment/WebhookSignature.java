package dev.fortpay.payment;

import java.time.Clock;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.config.SecretKeys;
import dev.fortpay.payment.gateway.TimestampedHmac;

/**
 * Signs and checks webhooks of FortPay's FAKE gateway (dev and tests).
 * Header:  X-FortPay-Signature: t=1735372800,v1=<hex HMAC-SHA256(webhook key, "1735372800." + raw body)>
 * Part 2: the scheme itself now lives in TimestampedHmac, because Stripe's real webhooks use the same one.
 * This class just binds it to FortPay's own webhook key and header name.
 */
@Component
public class WebhookSignature {

    public static final String HEADER = "X-FortPay-Signature";

    private final TimestampedHmac scheme;

    public WebhookSignature(SecretKeys keys, FortPayProperties properties, Clock clock) {
        this.scheme = new TimestampedHmac(keys.webhookKey(), properties.gateway().webhookTolerance(), clock);
    }

    /** Used by tests and the dev simulator to act as the gateway. */
    public String sign(String rawBody, long timestampSeconds) {
        return scheme.sign(rawBody, timestampSeconds);
    }

    public boolean isValid(String header, String rawBody) {
        return scheme.isValid(header, rawBody);
    }
}
