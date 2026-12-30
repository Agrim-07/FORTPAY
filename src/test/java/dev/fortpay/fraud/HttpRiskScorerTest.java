package dev.fortpay.fraud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Iterator;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.support.StubHttpServer;
import dev.fortpay.support.TestProperties;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

/**
 * Part 5: talking to the Python risk model. A stub HTTP server plays the model, so the test checks what FortPay sends
 * and how it survives a broken, slow or lying model (always "no score", never an exception that stops the payment).
 */
class HttpRiskScorerTest {

    private static final TransferSignals SIGNALS = new TransferSignals(150_000, 500_000, 0.3, 0, 0, true, 1.0, 120,
            true, true, 2);

    private final ObjectMapper json = JsonMapper.builder().build();
    private final AuditLog audit = mock(AuditLog.class);
    private StubHttpServer model;
    private HttpRiskScorer scorer;

    @BeforeEach
    void start() throws Exception {
        model = new StubHttpServer();
        scorer = new HttpRiskScorer(TestProperties.fraud(model.baseUrl()), audit);
    }

    @AfterEach
    void stop() {
        model.close();
    }

    @Test
    void sendsTheSignalsAndReadsTheScore() {
        model.respond(200, "{\"score\":0.93,\"modelVersion\":\"fraud-hgb-1\"}");
        assertThat(scorer.score(SIGNALS)).hasValue(0.93);
        assertThat(model.last().path()).isEqualTo("/score");
        JsonNode sent = json.readTree(model.last().body());
        assertThat(sent.get("deviceIsNew").asBoolean()).isTrue();
        assertThat(sent.get("amountPaise").asLong()).isEqualTo(150_000);
        verify(audit, never()).signal(any(), any(), any(), any());
    }

    @Test
    void theJsonFieldNamesMatchTheContractTheModelWasTrainedOn() throws Exception {
        JsonNode contract = json.readTree(Files.readString(Path.of("fraud-model/contract/example-signals.json")));
        JsonNode ours = json.valueToTree(SIGNALS);
        assertThat(names(ours.propertyNames().iterator())).isEqualTo(names(contract.propertyNames().iterator()));
    }

    @Test
    void anErrorASlowAnswerOrANonsenseScoreMeansNoScore() {
        model.respond(500, "{\"detail\":\"boom\"}");
        assertThat(scorer.score(SIGNALS)).isEmpty();
        model.respond(200, "{\"score\":7.5,\"modelVersion\":\"broken\"}");
        assertThat(scorer.score(SIGNALS)).isEmpty();
        model.respond(200, "{\"score\":0.1,\"modelVersion\":\"slow\"}");
        model.respondSlowly(Duration.ofSeconds(2));               // well over the 300 ms timeout
        assertThat(scorer.score(SIGNALS)).isEmpty();
        verify(audit, org.mockito.Mockito.times(3)).signal(eq(AuditEvent.FRAUD_SCORE_UNAVAILABLE), any(), any(), any());
    }

    private static TreeSet<String> names(Iterator<String> names) {
        TreeSet<String> sorted = new TreeSet<>();
        names.forEachRemaining(sorted::add);
        return sorted;
    }
}
