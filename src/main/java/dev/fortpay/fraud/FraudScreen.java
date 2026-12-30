package dev.fortpay.fraud;

import org.springframework.stereotype.Component;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.ApiException;
import dev.fortpay.config.FortPayProperties;

/**
 * Part 5 (closes ISSUE-002): the fraud check every transfer passes before any money moves.
 * Fits in: TransferAdmission calls screen(...) after the frozen-account, amount and recipient checks. Flow:
 * signals (SignalCollector) -> verdict (FraudEngine) -> BlockHold (after a refusal, everything needs a code for
 * 24 h) -> ALLOW: go on; BLOCK: refuse with 403 transfer_blocked;
 * CHALLENGE: go on only with a valid step-up code in X-Step-Up-Code (StepUpVerifier), otherwise 403 with what is
 * needed. Every CHALLENGE, BLOCK and step-up result is audited (the SIEM's fraud rules read them, playbook PB-03).
 * It runs outside any transaction, so those audit rows commit even though the request is refused.
 * What the client sees never includes the score or which rule fired: telling a fraudster "lower the amount below
 * Rs 2,000" is telling them how to get past the check.
 */
@Component
public class FraudScreen {

    private final boolean enabled;
    private final SignalCollector signals;
    private final FraudEngine engine;
    private final StepUpVerifier stepUp;
    private final BlockHold hold;
    private final AuditLog audit;

    public FraudScreen(FortPayProperties properties, SignalCollector signals, FraudEngine engine, StepUpVerifier stepUp,
            BlockHold hold, AuditLog audit) {
        this.hold = hold;
        this.enabled = properties.fraud().enabled();
        this.signals = signals;
        this.engine = engine;
        this.stepUp = stepUp;
        this.audit = audit;
    }

    public void screen(TransferAttempt attempt, String stepUpCode) {
        if (!enabled) {
            return;
        }
        FraudDecision decision = hold.apply(attempt.senderId(), engine.decide(signals.collect(attempt)));
        switch (decision.verdict()) {
            case ALLOW -> { }
            case BLOCK -> block(attempt, decision);
            case CHALLENGE -> challenge(attempt, decision, stepUpCode);
            default -> throw new IllegalStateException("unknown verdict " + decision.verdict());
        }
    }

    private void block(TransferAttempt attempt, FraudDecision decision) {
        audit.record(AuditEvent.FRAUD_BLOCKED, attempt.senderId(), attempt.ip(), detail(attempt, decision));
        throw ApiException.forbidden("transfer_blocked",
                "This payment can't be sent. Please contact FortPay support if you think this is a mistake");
    }

    private void challenge(TransferAttempt attempt, FraudDecision decision, String stepUpCode) {
        StepUpVerifier.Outcome outcome = stepUp.verify(attempt.senderId(), stepUpCode);
        switch (outcome) {
            case PASSED -> audit.record(AuditEvent.STEP_UP_PASSED, attempt.senderId(), attempt.ip(), detail(attempt, decision));
            case WRONG_CODE -> {
                audit.record(AuditEvent.STEP_UP_FAILED, attempt.senderId(), attempt.ip(), detail(attempt, decision));
                throw ApiException.forbidden("step_up_failed", "That authenticator code is wrong or was already used");
            }
            case CODE_NEEDED -> {
                audit.record(AuditEvent.FRAUD_CHALLENGED, attempt.senderId(), attempt.ip(), detail(attempt, decision));
                throw ApiException.forbidden("step_up_required",
                        "Confirm this payment: send it again with your authenticator code in the X-Step-Up-Code header");
            }
            case AUTHENTICATOR_NEEDED -> {
                audit.record(AuditEvent.FRAUD_CHALLENGED, attempt.senderId(), attempt.ip(), detail(attempt, decision));
                throw ApiException.forbidden("authenticator_required", "This payment needs an authenticator app that has"
                        + " been on for at least a day");
            }
            default -> throw new IllegalStateException("unknown step-up outcome " + outcome);
        }
    }

    private static String detail(TransferAttempt attempt, FraudDecision decision) {
        return decision.summary() + " amount=" + attempt.amountPaise() + " to=" + attempt.recipientId();
    }
}
