package dev.fortpay.retention;

import java.time.Duration;

/**
 * One kind of record and how long it is kept. sql is a DELETE with one parameter, :cutoff (now minus keep): every
 * row older than that goes. Fits in: RetentionService runs the rules in order; a new kind of record is a new rule,
 * not a change to the service (Open/Closed).
 */
public record RetentionRule(String name, Duration keep, String sql) {
}
