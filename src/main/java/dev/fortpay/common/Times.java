package dev.fortpay.common;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/**
 * One way to get "now" for the database: a UTC OffsetDateTime from the injected Clock.
 * Fits in: PostgreSQL TIMESTAMPTZ columns map cleanly to OffsetDateTime; using UTC everywhere avoids
 * time-zone bugs (the server's local zone never leaks into stored data).
 */
public final class Times {

    private Times() {
    }

    public static OffsetDateTime now(Clock clock) {
        return OffsetDateTime.now(clock.withZone(ZoneOffset.UTC));
    }
}
