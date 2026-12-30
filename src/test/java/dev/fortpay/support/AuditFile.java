package dev.fortpay.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Part 4, tests only: reads the JSON audit lines the app wrote to target/audit-test.json (application-test.yml), the
 * same file Filebeat would ship to the SIEM. Lets a test assert on exactly what the SIEM would receive.
 */
public final class AuditFile {

    private static final Path FILE = Path.of("target/audit-test.json");

    private AuditFile() {
    }

    /** Every line for one event.action, oldest first. */
    public static List<JsonNode> lines(ObjectMapper json, String action) {
        try {
            return Files.readAllLines(FILE).stream()
                    .map(json::readTree)
                    .filter(line -> action.equals(line.path("event").path("action").asString()))
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The newest line for one event.action whose fortpay.detail or user.id contains the given text. */
    public static JsonNode newest(ObjectMapper json, String action, String containing) {
        List<JsonNode> matching = lines(json, action).stream().filter(line -> line.toString().contains(containing)).toList();
        if (matching.isEmpty()) {
            throw new AssertionError("no " + action + " audit line containing " + containing);
        }
        return matching.getLast();
    }
}
