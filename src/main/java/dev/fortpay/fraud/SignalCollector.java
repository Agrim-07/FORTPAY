package dev.fortpay.fraud;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.stereotype.Component;

import dev.fortpay.common.Times;
import dev.fortpay.geo.GeoLocator;
import dev.fortpay.geo.GeoPoint;

/**
 * Part 5: turns a TransferAttempt into TransferSignals by reading the sender's own history (FraudQueries) and the
 * request's location (GeoLocator, part 4).
 * Two choices worth knowing:
 * - "Country is new" ignores logins from the last hour, so the attacker's own fresh login doesn't make their country
 *   look familiar. A user with no earlier located login has nothing to compare with: not new.
 * - A missing device id counts as a new device: an attacker would simply leave the header out otherwise.
 */
@Component
public class SignalCollector {

    private static final Duration HOUR = Duration.ofHours(1);
    private static final Duration DAY = Duration.ofDays(1);
    private static final double SECONDS_PER_DAY = 86_400.0;
    private static final ZoneId INDIA = ZoneId.of("Asia/Kolkata");

    private final FraudQueries queries;
    private final GeoLocator geo;
    private final Clock clock;

    public SignalCollector(FraudQueries queries, GeoLocator geo, Clock clock) {
        this.queries = queries;
        this.geo = geo;
        this.clock = clock;
    }

    public TransferSignals collect(TransferAttempt attempt) {
        OffsetDateTime now = Times.now(clock);
        long amount = attempt.amountPaise();
        long balance = queries.balanceOf(attempt.senderId());
        FraudQueries.Activity activity = queries.activity(attempt.senderId(), now.minus(HOUR), now.minus(DAY));
        double median = queries.medianAmount(attempt.senderId()).orElse((double) amount);
        double ageDays = Duration.between(queries.registeredAt(attempt.senderId()), now).toSeconds() / SECONDS_PER_DAY;
        return new TransferSignals(amount, balance, ratio(amount, balance), activity.transfersLastHour(),
                activity.amountLast24hPaise(), !queries.hasPaidBefore(attempt.senderId(), attempt.recipientId()),
                ratio(amount, median), ageDays, isNewDevice(attempt), isNewCountry(attempt, now),
                now.atZoneSameInstant(INDIA).getHour());
    }

    /** amount / base, with an empty wallet or no history counting as "all of it" (1.0) rather than dividing by zero. */
    private static double ratio(double amount, double base) {
        return base <= 0 ? 1.0 : amount / base;
    }

    private boolean isNewDevice(TransferAttempt attempt) {
        String hash = attempt.deviceHash();
        return hash == null || !queries.isKnownDevice(attempt.senderId(), hash);
    }

    private boolean isNewCountry(TransferAttempt attempt, OffsetDateTime now) {
        Optional<String> here = geo.locate(attempt.ip()).map(GeoPoint::countryIsoCode);
        if (here.isEmpty()) {
            return false;
        }
        Set<String> usual = queries.loginIpsBefore(attempt.senderId(), now.minus(HOUR)).stream()
                .map(geo::locate).flatMap(Optional::stream).map(GeoPoint::countryIsoCode)
                .filter(Objects::nonNull).collect(Collectors.toSet());
        return !usual.isEmpty() && !usual.contains(here.get());
    }
}
