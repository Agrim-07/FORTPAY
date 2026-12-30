package dev.fortpay.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import dev.fortpay.ledger.LedgerAuditor;
import dev.fortpay.payment.WebhookSignature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Base class for tests that run the WHOLE app (all filters, controllers, services and a real PostgreSQL)
 * and call it over simulated HTTP with MockMvc. Helper methods read like the user's actions:
 * signUp(), topUp(), transfer(). Every test uses fresh random emails, so tests never interfere.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestInfrastructure.class)
public abstract class IntegrationTest {

    @Autowired
    protected MockMvc mvc;
    @Autowired
    protected ObjectMapper json;
    @Autowired(required = false)   // absent in tests that switch on real SMTP delivery (EmailLoginFlowTest)
    protected CapturingOtpSender otp;
    @Autowired
    protected MutableClock clock;
    @Autowired
    protected WebhookSignature webhookSignature;
    @Autowired
    protected LedgerAuditor ledgerAuditor;

    /** A logged-in test user. */
    protected record TestUser(String email, String accessToken, String refreshToken) {
        public String bearer() {
            return "Bearer " + accessToken;
        }
    }

    protected static String uniqueEmail(String name) {
        return name + "-" + UUID.randomUUID().toString().substring(0, 8) + "@test.dev";
    }

    protected static String newKey() {
        return "key-" + UUID.randomUUID();
    }

    protected TestUser signUp(String name) throws Exception {
        String email = uniqueEmail(name);
        call(post("/api/auth/register"), Map.of("email", email, "displayName", name), null, null, 202);
        JsonNode tokens = call(post("/api/auth/otp/verify"), Map.of("email", email, "code", otp.lastCodeFor(email)),
                null, null, 200);
        return new TestUser(email, tokens.get("accessToken").asString(), tokens.get("refreshToken").asString());
    }

    /** Sends a JSON request and checks the status; returns the parsed JSON body (or null if empty). */
    protected JsonNode call(MockHttpServletRequestBuilder request, Object body, String bearer, String idempotencyKey,
            int expectedStatus) throws Exception {
        request.contentType(MediaType.APPLICATION_JSON);
        if (body != null) {
            request.content(json.writeValueAsString(body));
        }
        if (bearer != null) {
            request.header(HttpHeaders.AUTHORIZATION, bearer);
        }
        if (idempotencyKey != null) {
            request.header("Idempotency-Key", idempotencyKey);
        }
        MvcResult result = mvc.perform(request).andExpect(status().is(expectedStatus)).andReturn();
        String content = result.getResponse().getContentAsString();
        return content.isEmpty() ? null : json.readTree(content);
    }

    protected long balance(TestUser user) throws Exception {
        return call(get("/api/wallet"), null, user.bearer(), null, 200).get("balancePaise").asLong();
    }

    protected JsonNode createTopUp(TestUser user, long amountPaise) throws Exception {
        return call(post("/api/topups"), Map.of("amountPaise", amountPaise), user.bearer(), newKey(), 201);
    }

    /** Acts as the payment gateway: a correctly signed webhook. */
    protected JsonNode sendWebhook(String eventId, String type, String orderId, long amountPaise, int expectedStatus)
            throws Exception {
        String body = json.writeValueAsString(Map.of("id", eventId, "type", type,
                "data", Map.of("orderId", orderId, "amountPaise", amountPaise)));
        String header = webhookSignature.sign(body, clock.instant().getEpochSecond());
        MvcResult result = mvc.perform(post("/api/webhooks/gateway").contentType(MediaType.APPLICATION_JSON)
                .header(WebhookSignature.HEADER, header).content(body))
                .andExpect(status().is(expectedStatus)).andReturn();
        return json.readTree(result.getResponse().getContentAsString());
    }

    protected void topUp(TestUser user, long amountPaise) throws Exception {
        JsonNode intent = createTopUp(user, amountPaise);
        sendWebhook("evt_" + UUID.randomUUID(), "payment.captured", intent.get("gatewayOrderId").asString(),
                amountPaise, 200);
    }

    protected JsonNode transfer(TestUser from, String toEmail, long amountPaise, String key, int expectedStatus)
            throws Exception {
        return call(post("/api/transfers"), Map.of("toEmail", toEmail, "amountPaise", amountPaise, "note", "test"),
                from.bearer(), key, expectedStatus);
    }
}
