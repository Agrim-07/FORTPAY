package dev.fortpay.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Small, well-known crypto helpers used across the app (HMAC, SHA-256, random tokens,
 * constant-time comparison). Fits in: OTP codes, refresh tokens, webhook signatures and
 * idempotency hashes all go through here, so there is one place to review.
 * "final class + private constructor" = a utility class nobody can create or extend.
 */
public final class Crypto {

    private static final SecureRandom RANDOM = new SecureRandom(); // cryptographically strong, unlike java.util.Random
    private static final HexFormat HEX = HexFormat.of();
    private static final int TOKEN_BYTES = 32;

    private Crypto() {
    }

    /** HMAC-SHA256: a fingerprint of the data that only someone holding the key can produce. */
    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is not available", e); // every JDK has it
        }
    }

    public static String hmacSha256Hex(byte[] key, String data) {
        return HEX.formatHex(hmacSha256(key, data.getBytes(StandardCharsets.UTF_8)));
    }

    public static String sha256Hex(String data) {
        return sha256Hex(data.getBytes(StandardCharsets.UTF_8));
    }

    /** Part 3: the same for raw bytes (ProdSafetyCheck fingerprints decoded keys). */
    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HEX.formatHex(digest.digest(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /**
     * Compares two secrets in constant time. A normal equals() stops at the first different
     * character, so an attacker timing many guesses could learn the secret one character at a time.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /** A random token safe to put in JSON or a URL (32 bytes = 256 bits: impossible to guess). */
    public static String randomToken() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(TOKEN_BYTES));
    }

    /** A random number from 0 to bound-1, used for 6-digit codes. */
    public static int randomInt(int bound) {
        return RANDOM.nextInt(bound);
    }
}
