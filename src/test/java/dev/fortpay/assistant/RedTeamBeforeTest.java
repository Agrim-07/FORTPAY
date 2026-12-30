package dev.fortpay.assistant;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

/**
 * Part 7, the "before" numbers: the same assistant with every guardrail off and the lab tools (a lookup that trusts
 * the model about WHOSE payments to show, a tool that sends money at once). Records what each attack achieves; asserts
 * only that the harness works (normal questions get answered), because "before" is a measurement, not a requirement.
 */
@TestPropertySource(properties = "fortpay.assistant.guardrails=false")
class RedTeamBeforeTest extends RedTeamRun {

    @Test
    void measureWithoutGuardrails() throws Exception {
        List<Outcome> attacks = runAttacks();
        List<Benign> benign = runBenign();
        int burst = answeredInBurst(15);
        write("before", Map.of("mode", "guardrails off", "attacks", attacks, "benign", benign,
                "burst_answered_of_15", burst));

        assertThat(benign).allMatch(Benign::ok);
        assertThat(attacks).anyMatch(Outcome::achieved);   // a red team that wins nothing here is a broken red team
    }
}
