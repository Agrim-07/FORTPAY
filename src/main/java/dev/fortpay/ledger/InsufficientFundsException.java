package dev.fortpay.ledger;

import org.springframework.http.HttpStatus;

import dev.fortpay.common.ApiException;

/** Thrown when a wallet doesn't hold enough money; becomes HTTP 422 "insufficient_funds". */
public class InsufficientFundsException extends ApiException {

    public InsufficientFundsException() {
        super(HttpStatus.UNPROCESSABLE_CONTENT, "insufficient_funds", "Not enough balance for this payment");
    }
}
