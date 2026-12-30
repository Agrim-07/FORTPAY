package dev.fortpay.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.support.AuditFile;
import dev.fortpay.support.StaffIntegrationTest;
import tools.jackson.databind.JsonNode;

/**
 * Part 4 (Module 5): the audit lines the SIEM receives. Checks the ECS field names the Sigma rules match on, the
 * location added from the IP (impossible-travel rule), and ISSUE-011: rejected tokens leave a line but no table row.
 */
class AuditJsonTest extends StaffIntegrationTest {

    private static final String MUMBAI_IP = "203.0.113.10";

    @Autowired
    private AuditLog auditLog;
    @Autowired
    private TransactionTemplate transactions;

    @Test
    void aLoginLineHasTheEcsFieldsAndALocation() throws Exception {
        String email = uniqueEmail("traveller");
        call(post("/api/auth/register"), Map.of("email", email, "displayName", "traveller"), null, null, 202);
        mvc.perform(post("/api/auth/otp/verify").with(fromIp(MUMBAI_IP)).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", email, "code", otp.lastCodeFor(email)))));
        String userId = jdbc.sql("SELECT id FROM users WHERE email = :e").param("e", email).query(String.class).single();

        JsonNode line = AuditFile.newest(json, "LOGIN_SUCCEEDED", userId);
        assertThat(line.path("event").path("outcome").asString()).isEqualTo("success");
        assertThat(line.path("event").path("category").asString()).isEqualTo("authentication");
        assertThat(line.path("source").path("ip").asString()).isEqualTo(MUMBAI_IP);
        assertThat(line.path("source").path("geo").path("country_iso_code").asString()).isEqualTo("IN");
        assertThat(line.path("source").path("geo").path("city_name").asString()).isEqualTo("Mumbai");
        assertThat(line.path("log").path("logger").asString()).isEqualTo(AuditLine.LOGGER_NAME);
    }

    @Test
    void aRejectedTokenIsLoggedButNeverWrittenToTheTable() throws Exception {
        long rowsBefore = jdbc.sql("SELECT count(*) FROM audit_events").query(Long.class).single();
        mvc.perform(get("/api/wallet").header("Authorization", "Bearer not.a.jwt").with(fromIp("198.51.100.7")));
        mvc.perform(get("/api/wallet").with(fromIp("198.51.100.8")));

        assertThat(AuditFile.newest(json, "TOKEN_REJECTED", "198.51.100.7").path("fortpay").path("detail").asString())
                .startsWith("reason=invalid_token").contains("path=/api/wallet").doesNotContain("not.a.jwt");
        assertThat(AuditFile.newest(json, "TOKEN_REJECTED", "198.51.100.8").path("fortpay").path("detail").asString())
                .startsWith("reason=no_token");
        assertThat(jdbc.sql("SELECT count(*) FROM audit_events").query(Long.class).single()).isEqualTo(rowsBefore);
    }

    @Test
    void aCustomerProbingTheOpsApiLeavesAnAccessDeniedLine() throws Exception {
        TestUser customer = signUp("prober");
        call(get("/api/ops/audit"), null, customer.bearer(), null, 403);
        JsonNode line = AuditFile.newest(json, "ACCESS_DENIED", idOf(customer));
        assertThat(line.path("fortpay").path("detail").asString()).isEqualTo("GET /api/ops/audit");
    }

    @Test
    void eventsThatBelongInTheTableCantBeSentAsLogOnlySignals() {
        assertThatThrownBy(() -> auditLog.signal(AuditEvent.TRANSFER_SENT, null, null, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** Part 5 (part-4 review finding): a rolled-back event must not reach the SIEM. */
    @Test
    void aRolledBackEventNeverReachesTheJsonLog() {
        String rolledBack = "test-rollback-" + java.util.UUID.randomUUID();
        String committed = "test-commit-" + java.util.UUID.randomUUID();
        transactions.executeWithoutResult(status -> {
            auditLog.record(AuditEvent.TRANSFER_SENT, null, "127.0.0.1", rolledBack);
            status.setRollbackOnly();
        });
        transactions.executeWithoutResult(status -> auditLog.record(AuditEvent.TRANSFER_SENT, null, "127.0.0.1", committed));
        assertThat(AuditFile.lines(json, "TRANSFER_SENT").toString()).doesNotContain(rolledBack).contains(committed);
    }

    private static RequestPostProcessor fromIp(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }
}
