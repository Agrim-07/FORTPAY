package dev.fortpay.support;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

import org.springframework.core.io.ClassPathResource;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.config.FortPayProperties.Gateway;
import dev.fortpay.config.SecretKeys;
import dev.fortpay.payment.gateway.Provider;

/** Builds settings and keys for plain unit tests that don't start Spring. All keys here are fake. */
public final class TestProperties {

    public static final String RAZORPAY_KEY_ID = "rzp_test_unitTestKeyId";
    public static final String RAZORPAY_KEY_SECRET = "unit-test-razorpay-key-secret";
    public static final String RAZORPAY_WEBHOOK_SECRET = "unit-test-razorpay-webhook-secret";
    public static final String STRIPE_SECRET_KEY = "sk_test_unitTestSecretKey";
    public static final String STRIPE_WEBHOOK_SECRET = "whsec_unitTestWebhookSecret";

    private TestProperties() {
    }

    public static FortPayProperties withAuthLimit(int authRequestsPerMinute) {
        return build(authRequestsPerMinute, FortPayProperties.Otp.Delivery.CONSOLE, gateway(Provider.FAKE, "http://unused"));
    }

    public static FortPayProperties withGateway(Gateway gateway) {
        return build(20, FortPayProperties.Otp.Delivery.SMTP, gateway);
    }

    public static FortPayProperties withDelivery(FortPayProperties.Otp.Delivery delivery, Provider provider) {
        return build(20, delivery, gateway(provider, "http://unused"));
    }

    /** Gateway settings with fake test-mode keys; both real gateways point at baseUrl (a local stub server). */
    public static Gateway gateway(Provider provider, String baseUrl) {
        return new Gateway(provider, Duration.ofMinutes(5), Duration.ofSeconds(2), Duration.ofSeconds(2),
                new Gateway.Razorpay(baseUrl, RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET),
                new Gateway.Stripe(baseUrl, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET));
    }

    public static SecretKeys keys() {
        return new SecretKeys(withAuthLimit(20));
    }

    private static FortPayProperties build(int authRequestsPerMinute, FortPayProperties.Otp.Delivery delivery,
            Gateway gateway) {
        return new FortPayProperties(
                new FortPayProperties.Secrets(key("unit-test-jwt"), key("unit-test-pepper"), key("unit-test-totp"),
                        key("unit-test-webhook")),
                new FortPayProperties.Tokens("fortpay", Duration.ofMinutes(10), Duration.ofDays(14), Duration.ofMinutes(5)),
                new FortPayProperties.Otp(Duration.ofMinutes(5), 5, 3, Duration.ofMinutes(15), delivery,
                        "no-reply@fortpay.test", Duration.ZERO),
                gateway,
                limits(authRequestsPerMinute),
                geo(),
                fraud(""),
                rateStore(FortPayProperties.RateStore.Kind.MEMORY, ""),
                assistant(FortPayProperties.Assistant.Model.OLLAMA, true), retention());
    }

    /** Part 5: the fraud settings of application.yml, with the given risk-model URL ("" = rules only). */
    public static FortPayProperties.Fraud fraud(String scorerUrl) {
        return new FortPayProperties.Fraud(true, 10_000_000, 6, 15, 200_000, 200_000, 5.0, 100_000, 0.5, 0.85,
                scorerUrl, Duration.ofMillis(300), Duration.ofHours(24));
    }

    /** Part 4: the demo IP ranges shipped in src/main/resources/geo/. */
    public static FortPayProperties.Geo geo() {
        return new FortPayProperties.Geo(new ClassPathResource("geo/demo-ranges.csv"));
    }

    /** Part 3: the abuse limits; only the login limit varies in unit tests, the rest use the real defaults. */
    public static FortPayProperties.Limits limits(int authRequestsPerMinute) {
        return new FortPayProperties.Limits(10_000_000, 5_000_000, authRequestsPerMinute, 120, 30, 5, 5, 65_536);
    }

    /** Part 8: the retention settings of application.yml, with the daily job off. */
    public static FortPayProperties.Retention retention() {
        return new FortPayProperties.Retention("-", Duration.ofDays(1), Duration.ofDays(30), Duration.ofDays(30),
                Duration.ofDays(90), Duration.ofDays(30), Duration.ofDays(400), Duration.ofDays(400));
    }

    /** Part 7: the assistant settings of application.yml with the given model, guardrails on or off. */
    public static FortPayProperties.Assistant assistant(FortPayProperties.Assistant.Model model, boolean guardrails) {
        return new FortPayProperties.Assistant(true, model, "http://localhost:11434", "llama3.2:3b",
                Duration.ofSeconds(5), guardrails, 1000, 3, 10, Duration.ofMinutes(15));
    }

    /** Part 7: production-like settings except for the assistant. */
    public static FortPayProperties withAssistant(FortPayProperties.Assistant assistant) {
        FortPayProperties base = withDelivery(FortPayProperties.Otp.Delivery.SMTP, Provider.RAZORPAY);
        return new FortPayProperties(base.secrets(), base.tokens(), base.otp(), base.gateway(), base.limits(), base.geo(),
                base.fraud(), base.rateStore(), assistant, base.retention());
    }

    /** Part 6: where the rate-limit buckets live (MEMORY in almost every test). */
    public static FortPayProperties.RateStore rateStore(FortPayProperties.RateStore.Kind kind, String redisUrl) {
        return new FortPayProperties.RateStore(kind, redisUrl, "", Duration.ofMillis(200));
    }

    /** Part 3: the same settings with other secrets (ProdSafetyCheckTest feeds it the published dev keys). */
    public static FortPayProperties withSecrets(FortPayProperties.Secrets secrets) {
        FortPayProperties base = withDelivery(FortPayProperties.Otp.Delivery.SMTP, Provider.RAZORPAY);
        return new FortPayProperties(secrets, base.tokens(), base.otp(), base.gateway(), base.limits(), base.geo(), base.fraud(),
                base.rateStore(), base.assistant(), base.retention());
    }

    /** A 32-byte, base64-encoded fake key derived from a label. */
    private static String key(String label) {
        String padded = (label + "-".repeat(32)).substring(0, 32);
        return Base64.getEncoder().encodeToString(padded.getBytes(StandardCharsets.US_ASCII));
    }
}
