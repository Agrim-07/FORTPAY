package dev.fortpay.fraud;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.fortpay.audit.AuditLog;
import dev.fortpay.config.FortPayProperties;

/** Part 5: picks the RiskScorer: the Python model service if a URL is configured, otherwise none (rules only). */
@Configuration
public class FraudConfig {

    @Bean
    public RiskScorer riskScorer(FortPayProperties properties, AuditLog audit) {
        FortPayProperties.Fraud fraud = properties.fraud();
        return fraud.scorerUrl() == null || fraud.scorerUrl().isBlank() ? new NoRiskScorer() : new HttpRiskScorer(fraud, audit);
    }
}
