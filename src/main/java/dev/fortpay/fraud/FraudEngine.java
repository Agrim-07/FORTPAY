package dev.fortpay.fraud;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalDouble;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;

/**
 * Part 5 (closes ISSUE-002): decides ALLOW, CHALLENGE or BLOCK for one transfer from the rules and the risk model.
 * How: every FraudRule is asked; the model's score is turned into a verdict with two thresholds (score >= challenge
 * threshold = CHALLENGE, >= block threshold = BLOCK); the strictest verdict of all wins. Rules and model complement each
 * other: rules are hard limits that explain themselves (daily cap, velocity); the model notices combinations no single
 * rule covers (new device AND new country AND new recipient AND most of the balance), which is the account-takeover
 * pattern of tabletop TT-01.
 * Pure logic: no database, no HTTP (SignalCollector and RiskScorer do those), so it is unit-tested without Spring.
 */
@Component
public class FraudEngine {

    private final List<FraudRule> rules;
    private final RiskScorer scorer;
    private final double challengeAt;
    private final double blockAt;

    public FraudEngine(List<FraudRule> rules, RiskScorer scorer, FortPayProperties properties) {
        this.rules = List.copyOf(rules);
        this.scorer = scorer;
        this.challengeAt = properties.fraud().scoreChallenge();
        this.blockAt = properties.fraud().scoreBlock();
    }

    public FraudDecision decide(TransferSignals signals) {
        List<RuleHit> hits = rules.stream().map(rule -> rule.check(signals)).flatMap(Optional::stream).toList();
        Verdict verdict = Verdict.ALLOW;
        List<String> reasons = new ArrayList<>();
        for (RuleHit hit : hits) {
            verdict = verdict.strictest(hit.verdict());
            reasons.add(hit.rule());
        }
        OptionalDouble score = scorer.score(signals);
        if (score.isPresent()) {
            Verdict fromModel = fromScore(score.getAsDouble());
            if (fromModel != Verdict.ALLOW) {
                reasons.add("model_" + fromModel.name().toLowerCase(Locale.ROOT));
            }
            verdict = verdict.strictest(fromModel);
        }
        return new FraudDecision(verdict, reasons, score.isPresent() ? score.getAsDouble() : null);
    }

    private Verdict fromScore(double score) {
        if (score >= blockAt) {
            return Verdict.BLOCK;
        }
        return score >= challengeAt ? Verdict.CHALLENGE : Verdict.ALLOW;
    }
}
