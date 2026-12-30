package dev.fortpay.payment.gateway;

import org.springframework.http.HttpStatus;

import dev.fortpay.common.ApiException;

/**
 * The gateway could not open an order (down, too slow, or it refused our request).
 * Fits in: becomes HTTP 502 "gateway_unavailable" for the client. The client only ever sees this short, fixed
 * message; the gateway's own error text can contain internal details and is never passed on.
 */
public class GatewayException extends ApiException {

    private static final long serialVersionUID = 1L;

    public GatewayException(String internalReason, Throwable cause) {
        super(HttpStatus.BAD_GATEWAY, "gateway_unavailable", "The payment gateway is not available, please try again");
        initCause(new IllegalStateException(internalReason, cause));   // kept for our logs, never sent to the client
    }
}
