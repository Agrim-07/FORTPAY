package dev.fortpay.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;
import org.springframework.validation.annotation.Validated;

import dev.fortpay.payment.gateway.Provider;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

/**
 * Every FortPay setting, read from application.yml (keys start with "fortpay.").
 * Fits in: Spring fills this record at startup; @Validated makes the app refuse to start if a
 * required value (like a secret) is missing, instead of failing later in the middle of a payment.
 * Nested records keep related settings together (Single Responsibility).
 */
@Validated
@ConfigurationProperties("fortpay")
public record FortPayProperties(
        @Valid @NotNull Secrets secrets,
        @Valid @NotNull Tokens tokens,
        @Valid @NotNull Otp otp,
        @Valid @NotNull Gateway gateway,
        @Valid @NotNull Limits limits,
        @Valid @NotNull Geo geo,
        @Valid @NotNull Fraud fraud,
        @Valid @NotNull RateStore rateStore,
        @Valid @NotNull Assistant assistant,
        @Valid @NotNull Retention retention) {

    /** Base64-encoded random keys. Real values come from environment variables, never from Git. */
    public record Secrets(
            @NotBlank String jwtKey,
            @NotBlank String otpPepper,
            @NotBlank String totpEncryptionKey,
            @NotBlank String webhookKey) {
    }

    public record Tokens(
            @NotBlank String issuer,
            @NotNull Duration accessTokenTtl,
            @NotNull Duration refreshTokenTtl,
            @NotNull Duration mfaChallengeTtl) {
    }

    /**
     * Login-code settings. delivery picks how a code reaches the user: CONSOLE prints it in the log (dev profile
     * only) and SMTP sends a real email through the mail server set in spring.mail.*. mailFrom is the sender address.
     * Part 3: responseFloor is the minimum time "register" and "send code" take, so a registered email can't be told
     * apart from an unknown one by how fast the answer comes (pentest finding PT-08). Zero switches it off.
     */
    public record Otp(
            @NotNull Duration ttl,
            @Min(1) int maxAttempts,
            @Min(1) int maxRequestsPerWindow,
            @NotNull Duration requestWindow,
            @NotNull Delivery delivery,
            @NotBlank @Email String mailFrom,
            @NotNull Duration responseFloor) {

        public enum Delivery { CONSOLE, SMTP }
    }

    /**
     * Payment gateway settings. Exactly one provider is active (FAKE, RAZORPAY or STRIPE). Only the active
     * provider's keys are needed, so the nested Razorpay/Stripe records are checked when their gateway starts
     * (see TestModeKeys), not here. Timeouts stop a slow gateway from tying up our request threads.
     */
    public record Gateway(
            @NotNull Provider provider,
            @NotNull Duration webhookTolerance,
            @NotNull Duration connectTimeout,
            @NotNull Duration readTimeout,
            @NotNull Razorpay razorpay,
            @NotNull Stripe stripe) {

        /** Razorpay test keys come from Dashboard > Account and Settings > API keys (test mode). */
        public record Razorpay(String baseUrl, String keyId, String keySecret, String webhookSecret) {
        }

        /** Stripe test keys come from Dashboard > Developers > API keys, with "Test mode" switched on. */
        public record Stripe(String baseUrl, String secretKey, String webhookSecret) {
        }
    }

    /**
     * Money and abuse limits. Part 3 (pentest findings PT-01 to PT-06) adds the per-IP limit for webhooks, the per-user
     * limit on money-moving requests, the cap on unpaid top-ups, the cap on "no such recipient" answers (stops using
     * "send money" to test which emails have accounts) and the largest request body the API reads.
     */
    public record Limits(
            @Positive long maxTopUpPaise,
            @Positive long maxTransferPaise,
            @Positive int authRequestsPerMinute,
            @Positive int webhookRequestsPerMinute,
            @Positive int moneyRequestsPerMinute,
            @Positive int maxOpenTopUps,
            @Positive int unknownRecipientsPerHour,
            @Positive int maxRequestBodyBytes) {
    }

    /**
     * Part 6: where rate-limit buckets live (ISSUE-010). MEMORY keeps them in this instance (fine for one instance and
     * for tests); REDIS shares them between every instance through redisUrl (redis://host:6379, or rediss:// with TLS
     * in production). redisPassword is Redis's AUTH token, kept apart from the URL so it can come from a secret store
     * (empty = no AUTH, local demo only). timeout is how long one Redis command may take before the limit falls back
     * to this instance's memory.
     */
    public record RateStore(@NotNull Kind kind, String redisUrl, String redisPassword, @NotNull Duration timeout) {

        public enum Kind { MEMORY, REDIS }
    }

    /**
     * Part 4: where the IP-ranges file for CidrGeoLocator lives (classpath: or file: prefix). The audit trail uses it to
     * add a rough location to each event for the SIEM's impossible-travel rule.
     */
    public record Geo(@NotNull Resource ranges) {
    }

    /**
     * Part 5: the fraud check before every transfer (fraud package). Amounts in paise. scorerUrl empty = no risk model,
     * rules only. Score thresholds are probabilities from the model (0 to 1). authenticatorMinAge: how long an
     * authenticator must have been on before it can approve a held payment.
     */
    public record Fraud(
            boolean enabled,
            @Positive long dailyLimitPaise,
            @Positive int challengeTransfersPerHour,
            @Positive int blockTransfersPerHour,
            @Positive long newRecipientChallengePaise,
            @Positive long newDeviceChallengePaise,
            @Positive double spikeRatio,
            @Positive long spikeMinPaise,
            @DecimalMin("0") @DecimalMax("1") double scoreChallenge,
            @DecimalMin("0") @DecimalMax("1") double scoreBlock,
            String scorerUrl,
            @NotNull Duration scorerTimeout,
            @NotNull Duration authenticatorMinAge) {
    }

    /**
     * Part 7: the support assistant (an AI chat that answers questions about the user's own payments).
     * model: WORST_CASE is a built-in stand-in that obeys every instruction it reads (dev and tests: it makes the
     * red-team numbers reproducible and shows which defences hold even when the model is fooled); OLLAMA calls a local
     * model server at ollamaUrl. guardrails=false switches every defence off: a LAB setting for the "before" numbers,
     * refused by ProdSafetyCheck. maxToolCalls caps the tool calls one question may start (unbounded consumption).
     */
    public record Assistant(
            boolean enabled,
            @NotNull Model model,
            String ollamaUrl,
            String ollamaModel,
            @NotNull Duration modelTimeout,
            boolean guardrails,
            @Positive int maxInputChars,
            @Positive int maxToolCalls,
            @Positive int requestsPerMinute,
            @NotNull Duration draftLifetime) {

        public enum Model { WORST_CASE, OLLAMA }
    }

    /**
     * Part 8: how long each kind of record is kept before RetentionService deletes it (docs/compliance/DATA-INVENTORY.md
     * explains each choice). cron "-" switches the daily job off (tests run it by hand). auditLogs can't be under 400
     * days: the database itself refuses to delete younger audit rows (V7), so a smaller value would only fail.
     */
    public record Retention(
            @NotNull String cron,
            @NotNull Duration loginChallenges,
            @NotNull Duration sessions,
            @NotNull Duration idempotencyKeys,
            @NotNull Duration webhookEvents,
            @NotNull Duration assistantDrafts,
            @NotNull Duration knownDevices,
            @NotNull Duration auditLogs) {

        public static final Duration MIN_AUDIT_LOGS = Duration.ofDays(400);

        public Retention {
            if (auditLogs != null && auditLogs.compareTo(MIN_AUDIT_LOGS) < 0) {
                throw new IllegalArgumentException("fortpay.retention.audit-logs must be at least 400 days (PCI DSS 10.5.1)");
            }
        }
    }
}
