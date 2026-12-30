package dev.fortpay.payment;

import java.util.Objects;

import dev.fortpay.payment.gateway.Provider;

/**
 * A verified gateway event in FortPay's OWN shape, whatever gateway sent it.
 * Fits in: each GatewayWebhook (fake, Razorpay, Stripe) checks its gateway's signature and translates that
 * gateway's JSON into this record (Adapter pattern). WebhookService only ever sees this record, so it has no
 * gateway-specific code at all.
 * orderId is the gateway's order id (Razorpay order_..., Stripe pi_...); amountPaise and currency are what the
 * gateway says was paid. Events of a type we don't handle (OTHER) may have no order: they are only recorded and
 * acknowledged, because answering "400" would make the gateway retry them forever.
 */
public record GatewayEvent(Provider provider, String id, Type type, String orderId, long amountPaise, String currency) {

    public enum Type { CAPTURED, FAILED, OTHER }

    public GatewayEvent {
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(type, "type");
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("A gateway event needs an id");
        }
        if (type != Type.OTHER && (orderId == null || orderId.isBlank() || currency == null)) {
            throw new IllegalArgumentException("A payment event needs an order id and a currency");
        }
    }

    /** An event type FortPay doesn't act on: kept only so a repeat delivery is recognised. */
    public static GatewayEvent other(Provider provider, String id) {
        return new GatewayEvent(provider, id, Type.OTHER, "", 0, "");
    }
}
