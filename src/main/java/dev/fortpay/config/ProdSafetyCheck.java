package dev.fortpay.config;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import dev.fortpay.common.Crypto;
import dev.fortpay.payment.gateway.Provider;

/**
 * Refuses to start the PROD profile with settings that only make sense on a laptop:
 * the fake gateway (anyone holding the webhook key could "pay") or console login codes.
 * Fits in: a fail-fast check at startup (the constructor runs while Spring builds the app), the same idea as
 * SecretKeys refusing short keys. Test-mode-only gateway keys are checked by the gateways themselves.
 * Part 3 (pentest finding PT-10, found in code review): prod also refuses the fake keys that are PUBLISHED in this
 * repository (application-dev.yml and application-test.yml). Anyone can read them, so with the dev JWT key anyone
 * could sign a token for any user. Copying a dev key into a server's settings is an easy mistake, so the check stores
 * SHA-256 fingerprints of those keys (not the keys) and compares each configured key against them.
 */
@Component
@Profile("prod")
public final class ProdSafetyCheck {   // final: nothing can override the checks the constructor runs

    /** SHA-256 of the decoded bytes of every fake key in application-dev.yml and application-test.yml. */
    static final Set<String> PUBLISHED_KEY_FINGERPRINTS = Set.of(
            "52e3e543a8040f1fd4d6c87856ceb109978c4090504a886558c0a818048b6c91",   // dev jwt-key
            "ac4786b2976a646428124ca0b2f062cd1b6151c1cc90a7bd02d4585ceb4408b4",   // dev otp-pepper
            "6740bc85d7ad227c5b3d5f576a758df0edced13ef6763862574524f9e68d2da3",   // dev totp-encryption-key
            "4aebf1d761a276b6a5f7c5c38b51efe5ae1d2bf7afb2e9c994bfe7f2b769a9c0",   // dev webhook-key
            "7920d5f2e260b9b6e789ec90c7685d107c2f59ed06079eab5769f3b0839dcce8",   // test jwt-key
            "98673959e139af4f6059b7e521e31033a5addef7ca756bb098ffa5b4a6fd3fc9",   // test otp-pepper
            "a6d08829bc6d574a268110162a6c90dd6b73aa3d8cdc9c35ec94e0d6fab284ed",   // test totp-encryption-key
            "6fdb33cef8fb0209f219a0bcce13795149a4d16305ad9a48d52d24b00c449c6c");  // test webhook-key

    public ProdSafetyCheck(FortPayProperties properties) {
        List<String> problems = problemsWith(properties);
        if (!problems.isEmpty()) {
            throw new IllegalStateException("Unsafe production settings: " + String.join("; ", problems));
        }
    }

    private List<String> problemsWith(FortPayProperties properties) {
        List<String> problems = new ArrayList<>();
        if (properties.gateway().provider() == Provider.FAKE) {
            problems.add("fortpay.gateway.provider must be razorpay or stripe, not fake");
        }
        if (properties.otp().delivery() != FortPayProperties.Otp.Delivery.SMTP) {
            problems.add("fortpay.otp.delivery must be smtp");
        }
        FortPayProperties.Assistant assistant = properties.assistant();
        if (assistant.enabled() && !assistant.guardrails()) {
            problems.add("fortpay.assistant.guardrails=false is a lab setting (part 7 red team), never for production");
        }
        if (assistant.enabled() && assistant.model() == FortPayProperties.Assistant.Model.WORST_CASE) {
            problems.add("fortpay.assistant.model=worst_case is a test stand-in; use ollama or disable the assistant");
        }
        publishedKeysIn(properties.secrets()).forEach(name ->
                problems.add("fortpay.secrets." + name + " is a published dev/test key; generate a new one"));
        return problems;
    }

    private static List<String> publishedKeysIn(FortPayProperties.Secrets secrets) {
        Map<String, String> keys = Map.of("jwt-key", secrets.jwtKey(), "otp-pepper", secrets.otpPepper(),
                "totp-encryption-key", secrets.totpEncryptionKey(), "webhook-key", secrets.webhookKey());
        return keys.entrySet().stream()
                .filter(key -> PUBLISHED_KEY_FINGERPRINTS.contains(Crypto.sha256Hex(Base64.getDecoder().decode(key.getValue()))))
                .map(Map.Entry::getKey)
                .sorted()
                .toList();
    }
}
