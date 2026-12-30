package dev.fortpay.config;

import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Provides the clock every service uses for "now".
 * Fits in: services take a Clock instead of calling Instant.now() directly, so tests can swap in a
 * fixed or movable clock and check expiry rules (OTP 5 minutes, webhook 5-minute window) without sleeping.
 */
@Configuration
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
