// Examples for semgrep-rules/fortpay-rules.yml: "ruleid" lines MUST be flagged, "ok" lines must NOT be.
// Run with:  semgrep --test semgrep-rules/     (this file is never compiled; .semgrepignore keeps it out of scans)
package examples;

import java.util.Random;

class SecretComparisons {
    boolean bad(String signature, String expected) {
        // ruleid: fortpay-secret-compared-with-equals
        return signature.equals(expected);
    }

    boolean badToken(String refreshToken, String stored) {
        // ruleid: fortpay-secret-compared-with-equals
        return java.util.Objects.equals(refreshToken, stored);
    }

    boolean good(String signature, String expected) {
        // ok: fortpay-secret-compared-with-equals
        return Crypto.constantTimeEquals(signature, expected);
    }

    boolean notASecret(String currency) {
        // ok: fortpay-secret-compared-with-equals
        return currency.equals("INR");
    }
}

class Sql {
    static final String SELECT = "SELECT id FROM users ";

    void bad(JdbcClient jdbc, String email) {
        // ruleid: fortpay-sql-built-from-variables
        jdbc.sql("SELECT id FROM users WHERE email = '" + email + "'").query();
        // ruleid: fortpay-sql-built-from-variables
        jdbc.sql("SELECT id FROM %s".formatted(email)).query();
    }

    void good(JdbcClient jdbc, String email) {
        // ok: fortpay-sql-built-from-variables
        jdbc.sql(SELECT + "WHERE email = :email").param("email", email).query();
        // ok: fortpay-sql-built-from-variables
        jdbc.sql("SELECT id FROM users WHERE email = :email").param("email", email).query();
    }
}

class Randomness {
    int bad() {
        // ruleid: fortpay-insecure-random
        return new Random().nextInt(1_000_000);
    }

    double alsoBad() {
        // ruleid: fortpay-insecure-random
        return Math.random();
    }

    int good() {
        // ok: fortpay-insecure-random
        return Crypto.randomInt(1_000_000);
    }
}

class Logging {
    void bad(org.slf4j.Logger log, String email, String code) {
        // ruleid: fortpay-login-code-logged
        log.info("code for {} is {}", email, code);
    }

    void good(org.slf4j.Logger log, String email) {
        // ok: fortpay-login-code-logged
        log.info("code sent to {}", EmailAddress.mask(email));
    }
}

class Webhooks {
    // ruleid: fortpay-webhook-endpoint-without-signature-check
    @PostMapping("/api/webhooks/bad")
    String bad(String body) {
        return service.apply(body);
    }

    // ok: fortpay-webhook-endpoint-without-signature-check
    @PostMapping("/api/webhooks/good")
    String good(String header, String body) {
        if (!webhook.isAuthentic(header, body)) {
            throw new IllegalStateException();
        }
        return service.apply(body);
    }
}
