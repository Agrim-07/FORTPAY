package dev.fortpay.fraud.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudRule;
import dev.fortpay.fraud.RuleHit;
import dev.fortpay.fraud.TransferSignals;
import dev.fortpay.fraud.Verdict;

/**
 * Part 5: an amount far above what this user usually sends (spike-ratio times their median), and big enough to
 * matter (spike-min-paise, so Rs 10 after a history of Rs 1 payments doesn't count). CHALLENGE.
 */
@Component
public class AmountSpikeRule implements FraudRule {

    private final double ratio;
    private final long minPaise;

    public AmountSpikeRule(FortPayProperties properties) {
        this.ratio = properties.fraud().spikeRatio();
        this.minPaise = properties.fraud().spikeMinPaise();
    }

    @Override
    public Optional<RuleHit> check(TransferSignals signals) {
        return signals.amountToMedian() >= ratio && signals.amountPaise() >= minPaise
                ? Optional.of(new RuleHit("amount_spike", Verdict.CHALLENGE,
                        String.format(java.util.Locale.ROOT, "%.1fx the usual amount", signals.amountToMedian())))
                : Optional.empty();
    }
}
