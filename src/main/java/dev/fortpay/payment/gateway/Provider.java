package dev.fortpay.payment.gateway;

/**
 * The payment gateways FortPay can talk to. Exactly one is active, chosen by fortpay.gateway.provider.
 * Fits in: stored on every payment intent and every webhook event, so a webhook from one gateway can never
 * settle a payment that was opened at another (see WebhookService). webhookPath is the last part of the
 * gateway's webhook URL, /api/webhooks/{webhookPath}.
 */
public enum Provider {
    FAKE("gateway"),       // the built-in test gateway from part 1 (dev and tests only); path kept from part 1
    RAZORPAY("razorpay"),
    STRIPE("stripe");

    private final String webhookPath;

    Provider(String webhookPath) {
        this.webhookPath = webhookPath;
    }

    public String webhookPath() {
        return webhookPath;
    }
}
