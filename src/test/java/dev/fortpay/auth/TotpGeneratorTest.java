package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import org.apache.commons.codec.binary.Base32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Checks our hand-written TOTP against the official test vectors in RFC 6238, Appendix B
 * (SHA-1, secret "12345678901234567890"). The RFC lists 8-digit codes; we use the last 6 digits,
 * which is exactly what a 6-digit authenticator shows for the same moment.
 */
class TotpGeneratorTest {

    private static final byte[] RFC_SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
    private final TotpGenerator totp = new TotpGenerator();

    @ParameterizedTest
    @CsvSource({
            "59, 287082",
            "1111111109, 081804",
            "1111111111, 050471",
            "1234567890, 005924",
            "2000000000, 279037"
    })
    void matchesRfc6238TestVectors(long unixSeconds, String expectedCode) {
        assertThat(totp.codeAt(RFC_SECRET, unixSeconds / TotpGenerator.STEP_SECONDS)).isEqualTo(expectedCode);
    }

    @Test
    void acceptsCurrentAndNeighbouringStepButNotOlder() {
        String secret = new Base32().encodeAsString(RFC_SECRET);
        Instant now = Instant.ofEpochSecond(1_111_111_111L);
        long step = now.getEpochSecond() / TotpGenerator.STEP_SECONDS;

        assertThat(totp.matchingStep(secret, totp.codeAt(RFC_SECRET, step), now)).hasValue(step);
        assertThat(totp.matchingStep(secret, totp.codeAt(RFC_SECRET, step - 1), now)).hasValue(step - 1);
        assertThat(totp.matchingStep(secret, totp.codeAt(RFC_SECRET, step - 2), now)).isEmpty();
    }

    @Test
    void newSecretsAreRandomAndOtpauthUriIsWellFormed() {
        String first = totp.newSecret();
        assertThat(first).isNotEqualTo(totp.newSecret()).hasSize(32);   // 20 bytes -> 32 Base32 characters
        assertThat(totp.otpauthUri(first, "a@b.dev"))
                .startsWith("otpauth://totp/FortPay%3Aa%40b.dev?secret=" + first)
                .contains("digits=6", "period=30");
    }
}
