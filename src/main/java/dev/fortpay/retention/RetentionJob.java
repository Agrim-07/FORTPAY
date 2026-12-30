package dev.fortpay.retention;

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Runs RetentionService once a day (fortpay.retention.cron; "-" = off). With several app instances each runs it; that
 * is harmless, because a DELETE of rows that are already gone deletes nothing (idempotent).
 */
@Configuration
@EnableScheduling
public class RetentionJob {

    private static final Logger LOG = LoggerFactory.getLogger(RetentionJob.class);

    private final RetentionService retention;

    public RetentionJob(RetentionService retention) {
        this.retention = retention;
    }

    @Scheduled(cron = "${fortpay.retention.cron}")
    public void daily() {
        Map<String, Integer> deleted = retention.run();
        LOG.info("Retention run deleted {}", deleted);
    }
}
