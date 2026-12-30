package dev.fortpay.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;

/**
 * Switches on @Async (used by OtpDelivery to send emails off the request thread).
 * Spring Boot supplies the executor: with spring.threads.virtual.enabled=true it runs each task on a Java 21
 * virtual thread, and application.yml caps how many run at once (spring.task.execution.simple.concurrency-limit)
 * so a burst of sign-ins can't open hundreds of SMTP connections.
 */
@Configuration
@EnableAsync
public class AsyncConfig {
}
