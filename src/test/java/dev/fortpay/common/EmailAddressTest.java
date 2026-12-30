package dev.fortpay.common;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Emails are masked in logs: enough to tell deliveries apart, not a customer list. */
class EmailAddressTest {

    @Test
    void masksTheLocalPart() {
        assertThat(EmailAddress.mask("agrim@example.com")).isEqualTo("ag***@example.com");
        assertThat(EmailAddress.mask("a@example.com")).isEqualTo("a***@example.com");
        assertThat(EmailAddress.mask("no-at-sign")).isEqualTo("***");
        assertThat(EmailAddress.mask(null)).isEqualTo("***");
    }
}
