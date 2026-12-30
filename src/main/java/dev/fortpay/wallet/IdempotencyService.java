package dev.fortpay.wallet;

import java.time.Clock;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.ApiException;
import dev.fortpay.common.Crypto;
import dev.fortpay.common.Times;

import tools.jackson.databind.ObjectMapper;

/**
 * Makes "send money" safe to retry. The client sends a unique Idempotency-Key header per payment; if the
 * network drops and it retries with the same key, we return the FIRST answer instead of paying again.
 * How (one transaction with the payment itself):
 * 1. INSERT the key with ON CONFLICT DO NOTHING. If another request with the same key is still running,
 *    PostgreSQL makes this INSERT wait until that one commits or rolls back: no double processing.
 * 2. Inserted? Run the payment, store its JSON answer, commit both together.
 * 3. Not inserted? The key was used before: same request body -> replay the stored answer;
 *    different body -> 422, because reusing a key for a different payment is a client bug.
 * Part 2 adds findFinished(): a read-only early check, so a retried top-up doesn't call the gateway again.
 */
@Service
public class IdempotencyService {

    /** A replayed or fresh answer; the controller adds an "Idempotent-Replayed: true" header for replays. */
    public record Outcome<T>(T body, boolean replayed) {
    }

    private record StoredKey(String requestHash, String responseBody) {

        boolean isFinished() {
            return !responseBody.isEmpty();   // '' = the first request is still running (or rolled back)
        }
    }

    private static final Pattern KEY_FORMAT = Pattern.compile("[A-Za-z0-9_-]{8,100}");

    private final JdbcClient jdbc;
    private final ObjectMapper json;
    private final Clock clock;

    public IdempotencyService(JdbcClient jdbc, ObjectMapper json, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public <T> Outcome<T> run(UUID userId, String key, Object request, Class<T> responseType, Supplier<T> action) {
        String requestHash = hashOf(key, request);
        if (claim(userId, key, requestHash)) {
            T response = action.get();
            saveResponse(userId, key, json.writeValueAsString(response));
            return new Outcome<>(response, false);
        }
        return replay(load(userId, key).orElseThrow(), requestHash, responseType);
    }

    /**
     * Read-only early check, outside any transaction: if this key already has a FINISHED answer, return it
     * (or 422 if it was for a different request). Empty means "not finished yet": call run() as usual.
     */
    public <T> Optional<Outcome<T>> findFinished(UUID userId, String key, Object request, Class<T> responseType) {
        String requestHash = hashOf(key, request);
        return load(userId, key)
                .filter(StoredKey::isFinished)
                .map(stored -> replay(stored, requestHash, responseType));
    }

    private String hashOf(String key, Object request) {
        if (key == null || !KEY_FORMAT.matcher(key).matches()) {
            throw ApiException.badRequest("invalid_idempotency_key", "Idempotency-Key must be 8-100 letters, digits, - or _");
        }
        return Crypto.sha256Hex(json.writeValueAsString(request));
    }

    private <T> Outcome<T> replay(StoredKey stored, String requestHash, Class<T> responseType) {
        if (!stored.requestHash().equals(requestHash)) {
            throw ApiException.unprocessable("idempotency_key_reused",
                    "This Idempotency-Key was already used for a different request");
        }
        return new Outcome<>(json.readValue(stored.responseBody(), responseType), true);
    }

    private boolean claim(UUID userId, String key, String requestHash) {
        return jdbc.sql("""
                INSERT INTO idempotency_keys (user_id, idem_key, request_hash, response_body, created_at)
                VALUES (:user, :key, :hash, '', :now)
                ON CONFLICT (user_id, idem_key) DO NOTHING
                """)
                .param("user", userId)
                .param("key", key)
                .param("hash", requestHash)
                .param("now", Times.now(clock))
                .update() == 1;
    }

    private void saveResponse(UUID userId, String key, String body) {
        jdbc.sql("UPDATE idempotency_keys SET response_body = :body WHERE user_id = :user AND idem_key = :key")
                .param("body", body)
                .param("user", userId)
                .param("key", key)
                .update();
    }

    private Optional<StoredKey> load(UUID userId, String key) {
        return jdbc.sql("SELECT request_hash, response_body FROM idempotency_keys WHERE user_id = :user AND idem_key = :key")
                .param("user", userId)
                .param("key", key)
                .query(StoredKey.class)
                .optional();
    }
}
