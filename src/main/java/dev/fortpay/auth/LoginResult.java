package dev.fortpay.auth;

/**
 * Outcome of a correct email code: either you are logged in, or you must also send an authenticator code.
 * A sealed interface + records lets the controller use a "switch" that the compiler checks covers both cases.
 */
public sealed interface LoginResult permits LoginResult.LoggedIn, LoginResult.MfaRequired {

    record LoggedIn(TokenPair tokens) implements LoginResult {
    }

    record MfaRequired(String mfaToken) implements LoginResult {
    }
}
