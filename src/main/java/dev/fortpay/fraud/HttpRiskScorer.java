package dev.fortpay.fraud;

import java.util.OptionalDouble;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.config.FortPayProperties;

/**
 * Part 5: asks the Python risk-model service (fraud-model/, POST /score) for a score.
 * Fits in: created by FraudConfig when fortpay.fraud.scorer-url is set. Spring's RestClient does the HTTP and JSON.
 * The timeout is short (300 ms by default) because a person is waiting for the payment; a slow, down or broken model
 * answers "no score" and leaves a FRAUD_SCORE_UNAVAILABLE line in the audit log (log only: an attacker who can slow the
 * model down must not be able to flood the audit table too). A score outside 0..1 is treated as broken, not trusted.
 */
public final class HttpRiskScorer implements RiskScorer {

    private static final Logger log = LoggerFactory.getLogger(HttpRiskScorer.class);

    /** What the model service answers (fraud-model/fraud_model/service.py). */
    record ScoreResponse(double score, String modelVersion) {
    }

    private final RestClient http;
    private final AuditLog audit;

    public HttpRiskScorer(FortPayProperties.Fraud settings, AuditLog audit) {
        SimpleClientHttpRequestFactory requests = new SimpleClientHttpRequestFactory();
        requests.setConnectTimeout(settings.scorerTimeout());
        requests.setReadTimeout(settings.scorerTimeout());
        this.http = RestClient.builder().baseUrl(settings.scorerUrl()).requestFactory(requests).build();
        this.audit = audit;
    }

    @Override
    public OptionalDouble score(TransferSignals signals) {
        try {
            ScoreResponse answer = http.post().uri("/score").body(signals).retrieve().body(ScoreResponse.class);
            if (answer == null || answer.score() < 0 || answer.score() > 1) {
                return unavailable("bad answer");
            }
            return OptionalDouble.of(answer.score());
        } catch (RestClientException e) {
            return unavailable(e.getClass().getSimpleName());
        }
    }

    private OptionalDouble unavailable(String why) {
        log.warn("Risk model unavailable: {}", why);
        audit.signal(AuditEvent.FRAUD_SCORE_UNAVAILABLE, null, null, "why=" + why);
        return OptionalDouble.empty();
    }
}
