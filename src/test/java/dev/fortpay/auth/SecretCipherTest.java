package dev.fortpay.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.TestProperties;

/** AES-GCM must round-trip, use a fresh IV each time, and refuse altered data or the wrong owner. */
class SecretCipherTest {

    private final SecretCipher cipher = new SecretCipher(TestProperties.keys());

    @Test
    void roundTripsAndUsesAFreshIvEachTime() {
        String first = cipher.encrypt("JBSWY3DPEHPK3PXP", "user-1");
        assertThat(cipher.encrypt("JBSWY3DPEHPK3PXP", "user-1")).isNotEqualTo(first);
        assertThat(cipher.decrypt(first, "user-1")).isEqualTo("JBSWY3DPEHPK3PXP");
    }

    @Test
    void rejectsSecretCopiedToAnotherUser() {
        String encrypted = cipher.encrypt("JBSWY3DPEHPK3PXP", "user-1");
        assertThatThrownBy(() -> cipher.decrypt(encrypted, "user-2")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsTamperedCiphertext() {
        byte[] bytes = Base64.getDecoder().decode(cipher.encrypt("JBSWY3DPEHPK3PXP", "user-1"));
        bytes[bytes.length - 1] ^= 1;   // flip one bit
        String tampered = Base64.getEncoder().encodeToString(bytes);
        assertThatThrownBy(() -> cipher.decrypt(tampered, "user-1")).isInstanceOf(IllegalStateException.class);
    }
}
