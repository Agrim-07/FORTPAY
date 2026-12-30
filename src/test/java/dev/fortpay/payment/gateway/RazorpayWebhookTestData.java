package dev.fortpay.payment.gateway;

import org.springframework.http.HttpHeaders;

/** Razorpay-style webhook bodies and signatures for tests in other packages (delegates to RazorpayWebhookTest). */
public final class RazorpayWebhookTestData {

    private RazorpayWebhookTestData() {
    }

    public static String capturedBody(String orderId, long amountPaise, String currency) {
        return RazorpayWebhookTest.capturedBody(orderId, amountPaise, currency);
    }

    public static HttpHeaders signedHeaders(String body, String eventId) {
        return RazorpayWebhookTest.signedHeaders(body, eventId);
    }
}
