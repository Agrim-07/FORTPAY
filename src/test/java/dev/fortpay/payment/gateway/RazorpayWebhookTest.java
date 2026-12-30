package dev.fortpay.payment.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;

import dev.fortpay.common.Crypto;
import dev.fortpay.payment.GatewayEvent;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.json.JsonMapper;

/** Razorpay's webhook signature (HMAC of the raw body) and the translation of its JSON into a GatewayEvent. */
class RazorpayWebhookTest {

    private final RazorpayWebhook webhook = new RazorpayWebhook(
            TestProperties.withGateway(TestProperties.gateway(Provider.RAZORPAY, "http://unused")), JsonMapper.builder().build());

    static String capturedBody(String orderId, long amountPaise, String currency) {
        return """
                {"entity":"event","event":"payment.captured","contains":["payment"],
                 "payload":{"payment":{"entity":{"id":"pay_Test1","order_id":"%s","amount":%d,"currency":"%s",
                 "status":"captured"}}},"created_at":1767000000}""".formatted(orderId, amountPaise, currency);
    }

    static HttpHeaders signedHeaders(String body, String eventId) {
        HttpHeaders headers = new HttpHeaders();
        headers.set(RazorpayWebhook.SIGNATURE_HEADER, Crypto.hmacSha256Hex(
                TestProperties.RAZORPAY_WEBHOOK_SECRET.getBytes(StandardCharsets.UTF_8), body));
        headers.set(RazorpayWebhook.EVENT_ID_HEADER, eventId);
        return headers;
    }

    @Test
    void acceptsTheRightSignatureOnly() {
        String body = capturedBody("order_1", 500, "INR");
        HttpHeaders headers = signedHeaders(body, "evt_1");

        assertThat(webhook.isAuthentic(headers, body)).isTrue();
        assertThat(webhook.isAuthentic(headers, body.replace("500", "50000"))).isFalse();   // amount changed
        assertThat(webhook.isAuthentic(new HttpHeaders(), body)).isFalse();                 // no signature
    }

    @Test
    void translatesACapturedPayment() {
        String body = capturedBody("order_1", 500, "INR");

        GatewayEvent event = webhook.parse(signedHeaders(body, "evt_1"), body).orElseThrow();

        assertThat(event).isEqualTo(new GatewayEvent(Provider.RAZORPAY, "evt_1", GatewayEvent.Type.CAPTURED,
                "order_1", 500, "INR"));
    }

    @Test
    void withoutAnEventIdHeaderThePaymentIdAndTypeStillIdentifyTheEvent() {
        String body = capturedBody("order_1", 500, "INR");
        HttpHeaders headers = signedHeaders(body, "x");
        headers.remove(RazorpayWebhook.EVENT_ID_HEADER);

        assertThat(webhook.parse(headers, body).orElseThrow().id()).isEqualTo("pay_Test1:payment.captured");
    }

    @Test
    void otherEventTypesAreRecognisedButNotActedOn() {
        String body = "{\"event\":\"order.paid\",\"payload\":{}}";

        assertThat(webhook.parse(signedHeaders(body, "evt_2"), body).orElseThrow().type()).isEqualTo(GatewayEvent.Type.OTHER);
    }

    @Test
    void brokenJsonOrAMissingOrderIsNotAnEvent() {
        assertThat(webhook.parse(signedHeaders("not json", "e"), "not json")).isEmpty();
        String noOrder = capturedBody("", 500, "INR");
        assertThat(webhook.parse(signedHeaders(noOrder, "e"), noOrder)).isEmpty();
    }
}
