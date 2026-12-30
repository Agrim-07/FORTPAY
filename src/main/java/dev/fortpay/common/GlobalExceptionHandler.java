package dev.fortpay.common;

import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * Turns every error into the same small JSON shape and never leaks internals.
 * Fits in: @RestControllerAdvice makes Spring call these methods whenever a controller throws.
 * Security point (Module 2): a stack trace or SQL error in a response tells an attacker how the
 * app is built, so unexpected errors get a generic message plus an id that we log for ourselves.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String, Object>> handleApi(ApiException ex) {
        if (ex.status().is5xxServerError()) {
            // our side (or a gateway) failed: keep the hidden cause in OUR log; the client only gets the code
            log.warn("{} failed: {}", ex.code(), ex.getCause() == null ? "no cause" : ex.getCause().getMessage());
        }
        return ResponseEntity.status(ex.status()).body(Map.of("error", ex.code(), "message", ex.getMessage()));
    }

    /** @Valid failed: list which fields were wrong, without echoing the rejected values back. */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, String> fields = ex.getBindingResult().getFieldErrors().stream()
                .collect(Collectors.toMap(f -> f.getField(), f -> String.valueOf(f.getDefaultMessage()), (a, b) -> a));
        return ResponseEntity.badRequest().body(Map.of("error", "validation_failed", "fields", fields));
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    ResponseEntity<Map<String, Object>> handleUnreadable(Exception ex) {
        return ResponseEntity.badRequest().body(Map.of("error", "bad_request", "message", "Request could not be read"));
    }

    @ExceptionHandler(MissingRequestHeaderException.class)
    ResponseEntity<Map<String, Object>> handleMissingHeader(MissingRequestHeaderException ex) {
        return ResponseEntity.badRequest()
                .body(Map.of("error", "missing_header", "message", ex.getHeaderName() + " header is required"));
    }

    /** Anything we did not expect: log it with an id, answer with only the id. */
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> handleUnexpected(Exception ex) {
        if (ex instanceof ErrorResponse springError) {   // Spring's own errors (404 no such path, 405...) keep their status
            return ResponseEntity.status(springError.getStatusCode())
                    .body(Map.of("error", "request_rejected", "message", "Request not supported"));
        }
        String errorId = UUID.randomUUID().toString();
        log.error("Unexpected error id={}", errorId, ex);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("error", "internal_error", "message", "Something went wrong", "errorId", errorId));
    }
}
