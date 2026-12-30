package dev.fortpay.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import dev.fortpay.config.FortPayProperties.Otp.Delivery;
import dev.fortpay.payment.gateway.Provider;
import dev.fortpay.support.TestProperties;

/** The prod profile refuses laptop-only settings. */
class ProdSafetyCheckTest {

    @Test
    void refusesTheFakeGatewayAndConsoleCodesAndNamesBothProblems() {
        assertThatThrownBy(() -> new ProdSafetyCheck(TestProperties.withDelivery(Delivery.CONSOLE, Provider.FAKE)))
                .hasMessageContaining("fortpay.gateway.provider")
                .hasMessageContaining("fortpay.otp.delivery");
    }

    @Test
    void acceptsARealGatewayWithEmailCodes() {
        assertThatCode(() -> new ProdSafetyCheck(TestProperties.withDelivery(Delivery.SMTP, Provider.RAZORPAY)))
                .doesNotThrowAnyException();
    }

    /** Pentest finding PT-10: the fake keys published in application-dev.yml must never run a real server. */
    @Test
    void refusesThePublishedDevKeysAndNamesEachOne() {
        var devKeys = new FortPayProperties.Secrets("REVWLU9OTFktZmFrZS1qd3Qta2V5LW5vdC1zZWNyZXQh",
                "REVWLU9OTFktZmFrZS1vdHAtcGVwcGVyLW5vdHNlY3JldA==", "REVWLU9OTFktZmFrZS10b3RwLWFlcy1rZXktdW5zYWZl",
                "REVWLU9OTFktZmFrZS13ZWJob29rLWtleS11bnNhZmUh");
        assertThatThrownBy(() -> new ProdSafetyCheck(TestProperties.withSecrets(devKeys)))
                .hasMessageContaining("fortpay.secrets.jwt-key is a published dev/test key")
                .hasMessageContaining("fortpay.secrets.webhook-key is a published dev/test key")
                .hasMessageNotContaining("fortpay.gateway.provider");
    }

    /** Part 7: the red team's lab switch and the stand-in model are for tests, never for a real server. */
    @Test
    void refusesTheAssistantWithoutGuardrailsOrWithTheStandInModel() {
        assertThatThrownBy(() -> new ProdSafetyCheck(TestProperties.withAssistant(
                TestProperties.assistant(FortPayProperties.Assistant.Model.WORST_CASE, false))))
                .hasMessageContaining("fortpay.assistant.guardrails=false")
                .hasMessageContaining("fortpay.assistant.model=worst_case");
    }
}
