package dev.fortpay.auth;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Component;

import dev.fortpay.common.Crypto;
import dev.fortpay.config.SecretKeys;

/**
 * Encrypts small secrets (TOTP keys) before they go into the database, with AES-256-GCM.
 * Why: a TOTP secret must be readable by us (we need it to check codes), so it can't be hashed like a
 * password; encrypting it means a stolen database dump alone is useless.
 * GCM = encryption + a tamper-proof tag. "Associated data" (here: the user id) is checked too, so an
 * attacker with database write access can't copy their own encrypted secret onto someone else's row.
 * Stored format: base64( 12-byte random IV || ciphertext+tag ).
 */
@Component
public class SecretCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;       // the standard GCM nonce size
    private static final int TAG_BITS = 128;
    private static final int AES_256_KEY_BYTES = 32;

    private final SecretKey key;

    public SecretCipher(SecretKeys keys) {
        this.key = new SecretKeySpec(keys.totpEncryptionKey(), 0, AES_256_KEY_BYTES, "AES");
    }

    public String encrypt(String plaintext, String associatedData) {
        byte[] iv = Crypto.randomBytes(IV_BYTES);  // never reuse an IV with the same key in GCM
        byte[] ciphertext = run(Cipher.ENCRYPT_MODE, iv, associatedData, plaintext.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(ByteBuffer.allocate(iv.length + ciphertext.length)
                .put(iv).put(ciphertext).array());
    }

    public String decrypt(String stored, String associatedData) {
        ByteBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(stored));
        byte[] iv = new byte[IV_BYTES];
        buffer.get(iv);
        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);
        return new String(run(Cipher.DECRYPT_MODE, iv, associatedData, ciphertext), StandardCharsets.UTF_8);
    }

    private byte[] run(int mode, byte[] iv, String associatedData, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(input);   // decrypt throws AEADBadTagException if anything was altered
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret could not be encrypted or decrypted", e);
        }
    }
}
