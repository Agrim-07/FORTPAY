package dev.fortpay.payment;

import java.time.Clock;
import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.Crypto;
import dev.fortpay.common.Times;
import dev.fortpay.payment.PaymentIntentRepository.NewIntent;
import dev.fortpay.payment.PaymentIntentRepository.PaymentIntent;
import dev.fortpay.payment.gateway.GatewayOrder;
import dev.fortpay.payment.gateway.OrderRequest;
import dev.fortpay.payment.gateway.PaymentGateway;
import dev.fortpay.wallet.IdempotencyService;
import dev.fortpay.wallet.IdempotencyService.Outcome;

/**
 * Step 1 of adding money: open an order at the payment gateway and record a payment intent.
 * No money moves here. The wallet is only credited later, when the gateway's SIGNED webhook says the
 * payment was captured (WebhookService). Never trust the browser to say "I paid".
 * Part 2 order of work, chosen so a slow gateway can't hold a database connection:
 * 1. a retry of a request that already finished gets its stored answer, without calling the gateway again;
 * 2. the gateway call happens OUTSIDE any database transaction (it can take seconds);
 * 3. only then a short transaction stores the intent together with the idempotency key.
 * If two copies of the same request race past step 1, both call the gateway but only one intent is stored
 * (step 3 is idempotent); the other order stays unpaid at the gateway and is never credited.
 * Part 3 (pentest finding PT-04): the pentest opened 60 top-ups in a row; each one is a real order at the gateway (an
 * API call that counts against FortPay's gateway quota, and with some gateways costs money). Now a user may have at
 * most fortpay.limits.max-open-top-ups unpaid top-ups from the last 24 hours, and WebConfig limits money requests per
 * minute.
 * Part 4: the checks (frozen account, amount cap, open top-ups cap) moved to TopUpAdmission.
 */
@Service
public class TopUpService {

    /** cardId (part 8, optional): pay with a card the customer saved at the gateway; null = the gateway's checkout. */
    public record TopUpRequest(long amountPaise, UUID cardId) {
    }

    private final PaymentGateway gateway;
    private final PaymentIntentRepository intents;
    private final IdempotencyService idempotency;
    private final TransactionTemplate transaction;
    private final AuditLog audit;
    private final TopUpAdmission admission;
    private final Clock clock;

    public TopUpService(PaymentGateway gateway, PaymentIntentRepository intents, IdempotencyService idempotency,
            TransactionTemplate transaction, AuditLog audit, TopUpAdmission admission, Clock clock) {
        this.gateway = gateway;
        this.intents = intents;
        this.idempotency = idempotency;
        this.transaction = transaction;
        this.audit = audit;
        this.admission = admission;
        this.clock = clock;
    }

    public Outcome<PaymentIntent> create(UUID userId, TopUpRequest request, String idempotencyKey, String ip) {
        admission.checkRequest(userId, request, ip);
        Optional<Outcome<PaymentIntent>> finished = idempotency.findFinished(userId, idempotencyKey, request,
                PaymentIntent.class);
        if (finished.isPresent()) {
            return finished.get();
        }
        admission.checkOpenTopUps(userId, ip);
        UUID topUpId = UUID.randomUUID();
        GatewayOrder order = openOrder(userId, topUpId, request, idempotencyKey, ip);
        return transaction.execute(status -> idempotency.run(userId, idempotencyKey, request, PaymentIntent.class, () -> {
            PaymentIntent intent = intents.insert(new NewIntent(topUpId, userId, gateway.provider(), order.orderId(),
                    request.amountPaise()), Times.now(clock));
            audit.record(AuditEvent.TOPUP_CREATED, userId, ip,
                    "gateway=" + intent.provider() + " order=" + intent.gatewayOrderId());
            return intent;
        }));
    }

    @Transactional(readOnly = true)
    public PaymentIntent get(UUID userId, UUID topUpId) {
        return intents.findForUser(topUpId, userId)
                .orElseThrow(() -> ApiException.notFound("topup_not_found", "No top-up of yours has that id"));
    }

    private GatewayOrder openOrder(UUID userId, UUID topUpId, TopUpRequest request, String idempotencyKey, String ip) {
        // The gateway sees a hash, not the client's raw key or our user id; same user + key -> same gateway key.
        String gatewayKey = "fortpay-" + Crypto.sha256Hex(userId + ":" + idempotencyKey);
        String cardToken = admission.cardToken(userId, request);   // part 8: null, or the customer's own saved card
        try {
            return gateway.createOrder(new OrderRequest(topUpId, request.amountPaise(), gatewayKey, cardToken));
        } catch (ApiException e) {
            audit.record(AuditEvent.TOPUP_GATEWAY_FAILED, userId, ip, "gateway=" + gateway.provider());
            throw e;
        }
    }
}
