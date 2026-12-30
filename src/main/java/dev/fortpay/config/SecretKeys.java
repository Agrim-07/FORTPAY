package dev.fortpay.config;

import java.util.Base64;

import org.springframework.stereotype.Component;

/**
 * Decodes the four secrets once at startup and checks they are long enough.
 * Fits in: services ask this class for key bytes instead of reading config strings themselves,
 * so a weak or missing key stops the app at boot (fail fast) rather than weakening security quietly.
 */
@Component
public final class SecretKeys {   // final: nobody can subclass it to get at a half-built key object

    /** 32 bytes = 256 bits, the size HS256 and AES-256 expect. */
    static final int MIN_KEY_BYTES = 32;

    private final byte[] jwtKey;
    private final byte[] otpPepper;
    private final byte[] totpEncryptionKey;
    private final byte[] webhookKey;

    public SecretKeys(FortPayProperties properties) {
        FortPayProperties.Secrets secrets = properties.secrets();
        this.jwtKey = decode("jwt-key", secrets.jwtKey());
        this.otpPepper = decode("otp-pepper", secrets.otpPepper());
        this.totpEncryptionKey = decode("totp-encryption-key", secrets.totpEncryptionKey());
        this.webhookKey = decode("webhook-key", secrets.webhookKey());
    }

    private static byte[] decode(String name, String base64) {
        byte[] bytes = Base64.getDecoder().decode(base64);
        if (bytes.length < MIN_KEY_BYTES) {
            throw new IllegalStateException("fortpay.secrets." + name + " must be at least "
                    + MIN_KEY_BYTES + " random bytes (base64-encoded)");
        }
        return bytes;
    }

    // clone() hands out copies so no caller can change the stored key by accident
    public byte[] jwtKey() {
        return jwtKey.clone();
    }

    public byte[] otpPepper() {
        return otpPepper.clone();
    }

    public byte[] totpEncryptionKey() {
        return totpEncryptionKey.clone();
    }

    public byte[] webhookKey() {
        return webhookKey.clone();
    }
}
