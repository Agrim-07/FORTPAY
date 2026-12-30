package dev.fortpay.fraud;

import java.util.OptionalDouble;

/**
 * Part 5: a machine-learning risk score for a transfer, between 0 (looks normal) and 1 (looks like fraud).
 * Fits in: FraudEngine depends on this interface (Dependency Inversion). HttpRiskScorer asks the Python model service;
 * NoRiskScorer is used when no service is configured. Empty means "no score": the engine then decides on rules alone
 * (fail open, see the decision log: a down model must not stop every payment, and the rules still hold the hard caps).
 */
public interface RiskScorer {

    OptionalDouble score(TransferSignals signals);
}
