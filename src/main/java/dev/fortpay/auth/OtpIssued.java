package dev.fortpay.auth;

/**
 * "A login code was created for this email": the message OtpService sends to OtpDelivery (an application event).
 * Fits in: OtpService publishes it inside its database transaction; Spring hands it to OtpDelivery only AFTER
 * that transaction commits. toString() is overridden on purpose: a record's default toString() prints every
 * field, and this one holds a live login code that must never end up in a log line or an error message.
 */
public record OtpIssued(String email, String code) {

    @Override
    public String toString() {
        return "OtpIssued[email=" + email + ", code=******]";
    }
}
