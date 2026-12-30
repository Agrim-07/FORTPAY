package dev.fortpay.payment.gateway;

import java.util.Optional;

import org.springframework.http.HttpHeaders;

import dev.fortpay.payment.GatewayEvent;

/**
 * The receiving side of one gateway: how to tell a genuine webhook from a forged one, and how to read it.
 * Fits in: WebhookController calls isAuthentic() on the RAW body first and parse() only afterwards, so data
 * from an unauthenticated sender is never even parsed. One implementation per gateway (Strategy), each also an
 * Adapter from the gateway's JSON to FortPay's GatewayEvent. Exactly one is active, matching the gateway.
 */
public interface GatewayWebhook {

    Provider provider();

    boolean isAuthentic(HttpHeaders headers, String rawBody);

    /** @return the event, or empty if the body is not a well-formed event (or is a live-mode event) */
    Optional<GatewayEvent> parse(HttpHeaders headers, String rawBody);
}
