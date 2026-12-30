package dev.fortpay.fraud;

import java.util.Optional;

/**
 * Part 5: one fraud rule (Strategy pattern). FraudEngine asks every FraudRule bean in turn; adding a rule is one new
 * class with @Component and no change to the engine (Open/Closed). Rules are deliberately simple, one signal each:
 * they catch the obvious and explain themselves. Weighing several weak signals together is the risk model's job.
 */
public interface FraudRule {

    /** Empty when the rule has nothing to say about this transfer. */
    Optional<RuleHit> check(TransferSignals signals);
}
