package dev.fortpay.auth;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.OptionalLong;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.codec.binary.Base32;
import org.springframework.stereotype.Component;

import dev.fortpay.common.Crypto;

/**
 * Time-based one-time passwords (TOTP, RFC 6238): the 6-digit codes in Google Authenticator and similar apps.
 * How it works: the app and the server share a secret. Every 30 seconds both compute
 * HMAC-SHA1(secret, number_of_30s_steps_since_1970) and turn the result into 6 digits (RFC 4226 "dynamic
 * truncation"). No network is needed: matching codes prove the user holds the secret.
 * Fits in: TotpVerifier uses this to check codes; TotpEnrollmentService uses it to create secrets.
 * Written by hand (about 40 lines) so it can be learned; unit-tested against the RFC's own test vectors.
 */
@Component
public class TotpGenerator {

    static final int STEP_SECONDS = 30;
    static final int DIGITS = 6;
    private static final int DIGITS_MODULUS = 1_000_000;    // 10^DIGITS
    private static final int ALLOWED_DRIFT_STEPS = 1;        // accept the previous/next 30 s for clock skew
    private static final int SECRET_BYTES = 20;              // 160 bits, as RFC 4226 recommends
    private static final String ISSUER = "FortPay";
    private static final int LOW_NIBBLE = 0x0F;              // the lowest 4 bits of a byte
    private static final int DROP_SIGN_BIT = 0x7F;           // keeps the result a positive int
    private static final int UNSIGNED_BYTE = 0xFF;           // Java bytes are signed; this reads them as 0..255

    private final Base32 base32 = new Base32();

    public String newSecret() {
        return base32.encodeAsString(Crypto.randomBytes(SECRET_BYTES));
    }

    /** The link an authenticator app reads from a QR code. */
    public String otpauthUri(String base32Secret, String accountEmail) {
        String label = URLEncoder.encode(ISSUER + ":" + accountEmail, StandardCharsets.UTF_8);
        return "otpauth://totp/" + label + "?secret=" + base32Secret + "&issuer=" + ISSUER
                + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + STEP_SECONDS;
    }

    /** @return the time-step that matched (so the caller can block replays), or empty if no match */
    public OptionalLong matchingStep(String base32Secret, String code, Instant now) {
        byte[] key = base32.decode(base32Secret);
        long currentStep = now.getEpochSecond() / STEP_SECONDS;
        for (long step = currentStep - ALLOWED_DRIFT_STEPS; step <= currentStep + ALLOWED_DRIFT_STEPS; step++) {
            if (Crypto.constantTimeEquals(codeAt(key, step), code)) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    /** RFC 4226 HOTP value for one counter; TOTP just uses the time-step as the counter. */
    String codeAt(byte[] key, long step) {
        byte[] hash = hmacSha1(key, ByteBuffer.allocate(Long.BYTES).putLong(step).array()); // 8-byte big-endian counter
        int offset = hash[hash.length - 1] & LOW_NIBBLE;    // low 4 bits of the last byte pick a start position
        int binary = hash[offset] & DROP_SIGN_BIT;          // then read 4 bytes from there as one 31-bit number
        for (int i = 1; i < Integer.BYTES; i++) {
            binary = (binary << Byte.SIZE) | (hash[offset + i] & UNSIGNED_BYTE);
        }
        return String.format("%0" + DIGITS + "d", binary % DIGITS_MODULUS);
    }

    private static byte[] hmacSha1(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1"); // RFC 6238 default; authenticator apps expect SHA-1
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 is not available", e);
        }
    }
}
