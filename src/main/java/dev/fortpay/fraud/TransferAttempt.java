package dev.fortpay.fraud;

import java.util.UUID;

import dev.fortpay.common.Crypto;

/**
 * Part 5: who wants to pay whom, how much, from which device and IP: the input of the fraud check.
 * deviceId is the client's X-Device-Id header (a random id the app creates once per install); it is optional, and
 * only its SHA-256 is ever stored, so the table can't be used to track a device elsewhere.
 */
public record TransferAttempt(UUID senderId, UUID recipientId, long amountPaise, String deviceId, String ip) {

    /** null when the client sent no device id. */
    public String deviceHash() {
        return deviceId == null || deviceId.isBlank() ? null : Crypto.sha256Hex(deviceId);
    }
}
