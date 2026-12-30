package dev.fortpay.fraud;

import java.util.List;

/**
 * Part 5: the result of the fraud check: the verdict, every reason behind it (rule hits and the model's score), and
 * the score itself (null when the risk model was off or didn't answer in time).
 */
public record FraudDecision(Verdict verdict, List<String> reasons, Double score) {

    public FraudDecision {
        reasons = List.copyOf(reasons);
    }

    /** One line for the audit trail, e.g. "score=0.91 reasons=new_device;velocity". */
    public String summary() {
        return "score=" + (score == null ? "none" : String.format(java.util.Locale.ROOT, "%.2f", score))
                + " reasons=" + String.join(";", reasons);
    }
}
