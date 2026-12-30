package dev.fortpay.fraud;

import java.util.OptionalDouble;

/** Part 5: the RiskScorer used when fortpay.fraud.scorer-url is empty: never scores, so only the rules decide. */
public final class NoRiskScorer implements RiskScorer {

    @Override
    public OptionalDouble score(TransferSignals signals) {
        return OptionalDouble.empty();
    }
}
