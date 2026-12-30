package dev.fortpay.wallet;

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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import dev.fortpay.wallet.IdempotencyService.Outcome;
import dev.fortpay.wallet.WalletDtos.RefundReceipt;
import dev.fortpay.wallet.WalletDtos.RefundRequest;
import dev.fortpay.wallet.WalletDtos.TransferReceipt;
import dev.fortpay.wallet.WalletDtos.TransferRequest;
import dev.fortpay.wallet.WalletDtos.WalletView;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * Wallet endpoints: see balance and activity, send money, refund money you received.
 * Money-moving POSTs require an Idempotency-Key header (see IdempotencyService).
 */
@RestController
@RequestMapping("/api")
public class WalletController {

    static final String IDEMPOTENCY_HEADER = "Idempotency-Key";
    static final String REPLAYED_HEADER = "Idempotent-Replayed";
    static final String DEVICE_HEADER = "X-Device-Id";
    static final String STEP_UP_HEADER = "X-Step-Up-Code";

    private final WalletQueries queries;
    private final TransferService transfers;
    private final RefundService refunds;

    public WalletController(WalletQueries queries, TransferService transfers, RefundService refunds) {
        this.queries = queries;
        this.transfers = transfers;
        this.refunds = refunds;
    }

    @GetMapping("/wallet")
    public WalletView wallet(@AuthenticationPrincipal Jwt jwt, @RequestParam(defaultValue = "20") int limit) {
        return queries.view(CurrentUser.id(jwt), limit);
    }

    /** Part 5: X-Device-Id (optional) feeds the fraud check; X-Step-Up-Code answers a step_up_required refusal. */
    @PostMapping("/transfers")
    public ResponseEntity<TransferReceipt> send(@AuthenticationPrincipal Jwt jwt,
            @RequestHeader(IDEMPOTENCY_HEADER) String idempotencyKey,
            @RequestHeader(name = DEVICE_HEADER, required = false) String deviceId,
            @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUpCode,
            @Valid @RequestBody TransferRequest body, HttpServletRequest request) {
        TransferContext context = new TransferContext(ClientIp.of(request), deviceId, stepUpCode);
        return created(transfers.send(CurrentUser.id(jwt), body, idempotencyKey, context));
    }

    @PostMapping("/transfers/{transferId}/refunds")
    public ResponseEntity<RefundReceipt> refund(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID transferId,
            @RequestHeader(IDEMPOTENCY_HEADER) String idempotencyKey,
            @Valid @RequestBody RefundRequest body, HttpServletRequest request) {
        return created(refunds.refund(CurrentUser.id(jwt), transferId, body, idempotencyKey, ClientIp.of(request)));
    }

    /** 201 Created for both fresh and replayed answers (same response = the retry looks exactly like the first try). */
    static <T> ResponseEntity<T> created(Outcome<T> outcome) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .header(REPLAYED_HEADER, String.valueOf(outcome.replayed()))
                .body(outcome.body());
    }
}
