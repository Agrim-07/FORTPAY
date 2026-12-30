package dev.fortpay.fraud.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudRule;
import dev.fortpay.fraud.RuleHit;
import dev.fortpay.fraud.TransferSignals;
import dev.fortpay.fraud.Verdict;

/**
 * Part 5: many transfers in one hour ("velocity"): a script or an attacker emptying a wallet in small pieces to stay
 * under the per-transfer cap. CHALLENGE from challenge-transfers-per-hour, BLOCK from block-transfers-per-hour.
 */
@Component
public class VelocityRule implements FraudRule {

    private final int challengeFrom;
    private final int blockFrom;

    public VelocityRule(FortPayProperties properties) {
        this.challengeFrom = properties.fraud().challengeTransfersPerHour();
        this.blockFrom = properties.fraud().blockTransfersPerHour();
    }

    @Override
    public Optional<RuleHit> check(TransferSignals signals) {
        int thisOne = signals.transfersLastHour() + 1;
        if (thisOne >= blockFrom) {
            return Optional.of(new RuleHit("velocity", Verdict.BLOCK, thisOne + " transfers in 1 h"));
        }
        if (thisOne >= challengeFrom) {
            return Optional.of(new RuleHit("velocity", Verdict.CHALLENGE, thisOne + " transfers in 1 h"));
        }
        return Optional.empty();
    }
}
