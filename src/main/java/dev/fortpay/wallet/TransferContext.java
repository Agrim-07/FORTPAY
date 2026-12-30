package dev.fortpay.wallet;

/**
 * Part 5: what a transfer request carries besides its JSON body: the caller's IP, the app's device id
 * (X-Device-Id header, optional) and, when the fraud check asked for one, an authenticator code (X-Step-Up-Code).
 * Bundling them keeps TransferService's method signature short as the checks grow.
 */
public record TransferContext(String ip, String deviceId, String stepUpCode) {

    /** Device ids are random strings the app makes up; anything longer than this is not one. */
    static final int MAX_DEVICE_ID_LENGTH = 100;

    public TransferContext {
        if (deviceId != null && deviceId.length() > MAX_DEVICE_ID_LENGTH) {
            deviceId = deviceId.substring(0, MAX_DEVICE_ID_LENGTH);
        }
    }
}
