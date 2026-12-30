package dev.fortpay.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

import dev.fortpay.payment.DevGatewaySimulator;
import dev.fortpay.support.IntegrationTest;

/** Module 2 checks that apply to every response, plus "dev-only code is really off outside dev". */
class SecurityHeadersTest extends IntegrationTest {

    @Autowired
    private ApplicationContext context;

    @Test
    void responsesCarrySecurityHeaders() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().exists("Cache-Control"));
    }

    @Test
    void errorsNeverLeakInternals() throws Exception {
        String body = mvc.perform(post("/api/auth/otp/verify").contentType("application/json").content("{not json"))
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("Exception", "at dev.fortpay", "jackson");
    }

    @Test
    void devGatewaySimulatorDoesNotExistOutsideDevProfile() throws Exception {
        assertThat(context.getBeanNamesForType(DevGatewaySimulator.class)).isEmpty();
        TestUser user = signUp("prober");
        mvc.perform(post("/api/dev/gateway/capture/00000000-0000-0000-0000-000000000000")
                .header("Authorization", user.bearer()))
                .andExpect(status().isNotFound());
    }
}
