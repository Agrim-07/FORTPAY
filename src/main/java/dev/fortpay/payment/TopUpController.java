package dev.fortpay.payment;

import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import dev.fortpay.payment.PaymentIntentRepository.PaymentIntent;
import dev.fortpay.payment.TopUpService.TopUpRequest;
import dev.fortpay.wallet.IdempotencyService.Outcome;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Positive;

/** "Add money" endpoints: create a top-up (payment intent) and check its status. */
@RestController
@RequestMapping("/api/topups")
public class TopUpController {

    /** The request body; kept separate from TopUpService.TopUpRequest so validation stays at the HTTP edge. */
    public record CreateTopUp(@Positive long amountPaise, UUID cardId) {   // cardId: part 8, optional
    }

    private final TopUpService topUps;

    public TopUpController(TopUpService topUps) {
        this.topUps = topUps;
    }

    @PostMapping
    public ResponseEntity<PaymentIntent> create(@AuthenticationPrincipal Jwt jwt,
            @RequestHeader("Idempotency-Key") String idempotencyKey, @Valid @RequestBody CreateTopUp body,
            HttpServletRequest request) {
        Outcome<PaymentIntent> outcome = topUps.create(CurrentUser.id(jwt), new TopUpRequest(body.amountPaise(), body.cardId()),
                idempotencyKey, ClientIp.of(request));
        return ResponseEntity.status(HttpStatus.CREATED)
                .header("Idempotent-Replayed", String.valueOf(outcome.replayed()))
                .body(outcome.body());
    }

    @GetMapping("/{topUpId}")
    public PaymentIntent get(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID topUpId) {
        return topUps.get(CurrentUser.id(jwt), topUpId);
    }
}
