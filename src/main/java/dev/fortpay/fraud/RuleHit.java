package dev.fortpay.fraud;

/** Part 5: one fraud rule that fired: its name, how strict it is, and why (written to the audit trail). */
public record RuleHit(String rule, Verdict verdict, String reason) {
}
