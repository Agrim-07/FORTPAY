package dev.fortpay.auth;

/**
 * What a successful login (or refresh) gives the client.
 * accessToken: a short-lived JWT sent as "Authorization: Bearer ..." on every API call.
 * refreshToken: a long random string used only to get the next pair; it changes on every use.
 */
public record TokenPair(String accessToken, long expiresInSeconds, String refreshToken) {
}
