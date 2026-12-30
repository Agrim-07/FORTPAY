package dev.fortpay.support;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import dev.fortpay.auth.OtpSender;

/** Test stand-in for email: remembers the last code "sent" to each address so tests can log in. */
public class CapturingOtpSender implements OtpSender {

    private final Map<String, String> lastCodes = new ConcurrentHashMap<>();

    @Override
    public void send(String email, String code) {
        lastCodes.put(email, code);
    }

    public String lastCodeFor(String email) {
        String code = lastCodes.get(email);
        if (code == null) {
            throw new IllegalStateException("No code was sent to " + email);
        }
        return code;
    }
}
