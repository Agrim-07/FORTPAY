package dev.fortpay.auth;

import java.time.Instant;

/**
 * Part 4, tests only: lets tests in other packages compute the current authenticator code without making
 * TotpGenerator's internals public in the real app (it lives in the same package, so it can see them).
 */
public final class TotpTestCodes {

    private TotpTestCodes() {
    }

    public static String codeAt(TotpGenerator generator, byte[] key, Instant now) {
        return generator.codeAt(key, now.getEpochSecond() / TotpGenerator.STEP_SECONDS);
    }
}
