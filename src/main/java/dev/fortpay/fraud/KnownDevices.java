package dev.fortpay.fraud;

import java.time.Clock;

import org.springframework.stereotype.Component;

import dev.fortpay.common.Times;

/**
 * Part 5: remembers the device of a successful payment, so the next payment from it isn't "from a new device".
 * Fits in: TransferService calls remember(...) inside the transfer's transaction, so a device becomes known only if
 * the money really moved (a refused or rolled-back transfer teaches the check nothing). A login does NOT make a device
 * known: the attacker of tabletop TT-01 logged in successfully, and that must not vouch for their phone.
 */
@Component
public class KnownDevices {

    private final FraudQueries queries;
    private final Clock clock;

    public KnownDevices(FraudQueries queries, Clock clock) {
        this.queries = queries;
        this.clock = clock;
    }

    public void remember(TransferAttempt attempt) {
        String hash = attempt.deviceHash();
        if (hash != null) {
            queries.rememberDevice(attempt.senderId(), hash, Times.now(clock));
        }
    }
}
