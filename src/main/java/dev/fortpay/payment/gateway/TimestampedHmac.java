package dev.fortpay.payment.gateway;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

import dev.fortpay.common.Crypto;

/**
 * One webhook signature scheme, used by Stripe and copied by FortPay's fake gateway:
 *   header value:  t=1735372800,v1=<hex HMAC-SHA256(key, "1735372800." + raw body)>
 * - Only the gateway and FortPay know the key, so only they can produce a valid v1.
 * - The timestamp is inside the signed text and must be within the tolerance (5 minutes), so a captured
 *   request can't be replayed next week.
 * - Several v1 values may appear (Stripe sends one per active secret while you rotate secrets); any match counts.
 * Fits in: a plain class (not a Spring bean) so each user (WebhookSignature, StripeWebhook) builds one with its
 * own key. Part 1 had this logic inside WebhookSignature; part 2 moved it here so Stripe reuses it (no duplication).
 */
public final class TimestampedHmac {

    private static final Pattern TIMESTAMP = Pattern.compile("\\d{1,12}");   // seconds since 1970, sane length
    private static final String SIGNATURE_FIELD = "v1";
    private static final String TIMESTAMP_FIELD = "t";

    private record Parsed(long timestamp, List<String> signatures) {
    }

    private final byte[] key;
    private final Duration tolerance;
    private final Clock clock;

    public TimestampedHmac(byte[] key, Duration tolerance, Clock clock) {
        this.key = key.clone();
        this.tolerance = tolerance;
        this.clock = clock;
    }

    /** Acts as the gateway: used by tests and the dev simulator. */
    public String sign(String rawBody, long timestampSeconds) {
        return TIMESTAMP_FIELD + "=" + timestampSeconds + "," + SIGNATURE_FIELD + "=" + expected(rawBody, timestampSeconds);
    }

    public boolean isValid(String header, String rawBody) {
        return parse(header)
                .filter(parsed -> Math.abs(clock.instant().getEpochSecond() - parsed.timestamp()) <= tolerance.toSeconds())
                .map(parsed -> matchesAny(parsed, expected(rawBody, parsed.timestamp())))
                .orElse(false);
    }

    private String expected(String rawBody, long timestamp) {
        return Crypto.hmacSha256Hex(key, timestamp + "." + rawBody);
    }

    private static boolean matchesAny(Parsed parsed, String expected) {
        boolean match = false;
        for (String candidate : parsed.signatures()) {
            match |= Crypto.constantTimeEquals(candidate, expected);   // check all of them: no early exit
        }
        return match;
    }

    /** "t=123,v1=abc,v1=def" -> Parsed(123, [abc, def]); anything malformed -> empty. */
    private static Optional<Parsed> parse(String header) {
        if (header == null) {
            return Optional.empty();
        }
        Map<String, List<String>> fields = fields(header);
        List<String> timestamps = fields.getOrDefault(TIMESTAMP_FIELD, List.of());
        List<String> signatures = fields.getOrDefault(SIGNATURE_FIELD, List.of());
        if (timestamps.isEmpty() || signatures.isEmpty() || !TIMESTAMP.matcher(timestamps.getFirst()).matches()) {
            return Optional.empty();
        }
        return Optional.of(new Parsed(Long.parseLong(timestamps.getFirst()), signatures));
    }

    /** "t=1,v1=a,v1=b" -> {t=[1], v1=[a, b]}. Parts without "=" are skipped. Values keep their order. */
    private static Map<String, List<String>> fields(String header) {
        Map<String, List<String>> fields = new HashMap<>();
        for (String part : header.split(",")) {
            String[] pair = part.trim().split("=", 2);
            if (pair.length == 2) {
                fields.computeIfAbsent(pair[0], name -> new ArrayList<>()).add(pair[1]);
            }
        }
        return fields;
    }
}
