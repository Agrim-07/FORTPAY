package dev.fortpay.support;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.task.SyncTaskExecutor;
import org.springframework.core.task.TaskExecutor;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Everything integration tests swap in:
 * - a REAL PostgreSQL 16 in Docker (Testcontainers), because our safety rules live in PostgreSQL itself
 *   (triggers, CHECK constraints, row locks) and an in-memory fake database would not test them;
 *   @ServiceConnection points Spring's datasource at it automatically;
 * - a movable clock and a code-capturing OTP sender;
 * - (part 2) a SYNCHRONOUS executor for @Async work: login codes are then delivered before the HTTP call returns,
 *   so a test can read the code straight away instead of waiting and guessing. It is still delivered only AFTER
 *   the transaction commits, exactly as in production; only the "other thread" part is switched off.
 * Needs Docker running on the machine that runs the tests.
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestInfrastructure {

    @Bean
    @ServiceConnection
    PostgreSQLContainer postgres() {
        return new PostgreSQLContainer("postgres:16-alpine");
    }

    @Bean
    @Primary
    MutableClock testClock() {
        return new MutableClock();
    }

    /** Not created when a test switches on real SMTP delivery (then SmtpOtpSender is the one and only sender). */
    @Bean
    @ConditionalOnProperty(name = "fortpay.otp.delivery", havingValue = "console", matchIfMissing = true)
    CapturingOtpSender capturingOtpSender() {
        return new CapturingOtpSender();
    }

    /** The name "taskExecutor" is what @EnableAsync looks for; Spring Boot then skips its own executor. */
    @Bean(name = "taskExecutor")
    TaskExecutor taskExecutor() {
        return new SyncTaskExecutor();
    }
}
