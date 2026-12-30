package dev.fortpay.auth;

/**
 * How a one-time code reaches the user (email, SMS...).
 * Fits in: OtpService depends on this interface, not on any concrete sender (Dependency Inversion),
 * so swapping console -> email -> SMS changes one class and no business logic (Open/Closed).
 */
public interface OtpSender {

    void send(String email, String code);
}
