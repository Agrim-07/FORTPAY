package dev.fortpay.auth;

import java.time.Duration;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;

/**
 * Makes an action take at least a fixed time (part 3, pentest finding PT-08, closes ISSUE-006).
 * Why: "send me a code" answers the same words for every email (anti-enumeration), but for a REGISTERED email the
 * server also writes a code row and an audit row, so the answer came about 3 ms later. Measured over many requests,
 * that gap tells an attacker which emails have accounts. Padding both paths to the same floor (100 ms by default, far
 * above the real 5 to 20 ms) removes the gap.
 * Why padding and not "do the same database work for unknown emails": fake rows for every typed email would let
 * anyone fill the database, and keeping two code paths exactly equal is fragile. The floor is one rule in one place.
 * Limit: if the real work ever takes longer than the floor (a very slow database), the gap returns. The floor is a
 * setting, and the pentest timing case re-measures it.
 * Cost: the request waits on a virtual thread (Java 21), which costs almost nothing while sleeping.
 */
@Component
public class ResponseTimeFloor {

    private final long floorNanos;

    public ResponseTimeFloor(FortPayProperties properties) {
        this.floorNanos = properties.otp().responseFloor().toNanos();
    }

    /** Runs the action, then waits out whatever is left of the floor, even when the action throws. */
    public void run(Runnable action) {
        long started = System.nanoTime();
        try {
            action.run();
        } finally {
            waitRemaining(started);
        }
    }

    private void waitRemaining(long started) {
        long remaining = floorNanos - (System.nanoTime() - started);
        if (remaining <= 0) {
            return;
        }
        try {
            Thread.sleep(Duration.ofNanos(remaining));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();   // keep the interrupt flag for whoever stops this thread
        }
    }
}
