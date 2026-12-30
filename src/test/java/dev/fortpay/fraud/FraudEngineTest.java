package dev.fortpay.fraud;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.OptionalDouble;

import org.junit.jupiter.api.Test;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.rules.AmountSpikeRule;
import dev.fortpay.fraud.rules.DailyLimitRule;
import dev.fortpay.fraud.rules.NewDeviceRule;
import dev.fortpay.fraud.rules.NewRecipientRule;
import dev.fortpay.fraud.rules.VelocityRule;
import dev.fortpay.support.TestProperties;

/** Part 5: the engine's decision logic and every rule, without Spring or a database. */
class FraudEngineTest {

    private static final FortPayProperties SETTINGS = TestProperties.withGateway(
            TestProperties.gateway(dev.fortpay.payment.gateway.Provider.FAKE, "http://unused"));

    /** A normal Rs 500 payment from a known device to someone paid before, in the afternoon. */
    private static TransferSignals normal() {
        return new TransferSignals(50_000, 500_000, 0.1, 0, 0, false, 1.0, 200, false, false, 15);
    }

    private static TransferSignals with(long amount, boolean newRecipient, boolean newDevice, int lastHour, long last24h,
            double toMedian) {
        return new TransferSignals(amount, 5_000_000, amount / 5_000_000.0, lastHour, last24h, newRecipient, toMedian,
                200, newDevice, false, 15);
    }

    private static List<FraudRule> allRules() {
        return List.of(new DailyLimitRule(SETTINGS), new VelocityRule(SETTINGS), new NewRecipientRule(SETTINGS),
                new NewDeviceRule(SETTINGS), new AmountSpikeRule(SETTINGS));
    }

    private static FraudEngine engine(OptionalDouble score) {
        return new FraudEngine(allRules(), signals -> score, SETTINGS);
    }

    @Test
    void aNormalPaymentIsAllowed() {
        FraudDecision decision = engine(OptionalDouble.of(0.05)).decide(normal());
        assertThat(decision.verdict()).isEqualTo(Verdict.ALLOW);
        assertThat(decision.reasons()).isEmpty();
    }

    @Test
    void eachRuleFiresOnItsOwnSignalAtItsThreshold() {
        FraudEngine rulesOnly = engine(OptionalDouble.empty());
        assertThat(rulesOnly.decide(with(200_000, true, false, 0, 0, 1)).reasons()).containsExactly("new_recipient");
        assertThat(rulesOnly.decide(with(199_999, true, false, 0, 0, 1)).verdict()).isEqualTo(Verdict.ALLOW);
        assertThat(rulesOnly.decide(with(200_000, false, true, 0, 0, 1)).reasons()).containsExactly("new_device");
        assertThat(rulesOnly.decide(with(100_000, false, false, 0, 0, 5.0)).reasons()).containsExactly("amount_spike");
        assertThat(rulesOnly.decide(with(99_999, false, false, 0, 0, 50.0)).verdict()).isEqualTo(Verdict.ALLOW);
    }

    @Test
    void velocityChallengesTheSixthTransferAndBlocksTheFifteenth() {
        FraudEngine rulesOnly = engine(OptionalDouble.empty());
        assertThat(rulesOnly.decide(with(1_000, false, false, 4, 0, 1)).verdict()).isEqualTo(Verdict.ALLOW);
        assertThat(rulesOnly.decide(with(1_000, false, false, 5, 0, 1)).verdict()).isEqualTo(Verdict.CHALLENGE);
        assertThat(rulesOnly.decide(with(1_000, false, false, 14, 0, 1)).verdict()).isEqualTo(Verdict.BLOCK);
    }

    @Test
    void theDailyLimitBlocksEvenWhenEverythingElseLooksFine() {
        FraudDecision decision = engine(OptionalDouble.of(0.0)).decide(with(1_000, false, false, 0, 9_999_500, 1));
        assertThat(decision.verdict()).isEqualTo(Verdict.BLOCK);
        assertThat(decision.reasons()).containsExactly("daily_limit");
    }

    @Test
    void theModelCanRaiseAVerdictThatNoRuleRaised() {
        assertThat(engine(OptionalDouble.of(0.6)).decide(normal()).verdict()).isEqualTo(Verdict.CHALLENGE);
        FraudDecision blocked = engine(OptionalDouble.of(0.9)).decide(normal());
        assertThat(blocked.verdict()).isEqualTo(Verdict.BLOCK);
        assertThat(blocked.reasons()).containsExactly("model_block");
        assertThat(blocked.summary()).startsWith("score=0.90");
    }

    @Test
    void theStrictestVerdictWinsAndALowScoreNeverLowersARuleVerdict() {
        FraudDecision decision = engine(OptionalDouble.of(0.01)).decide(with(300_000, true, true, 0, 0, 1));
        assertThat(decision.verdict()).isEqualTo(Verdict.CHALLENGE);
        assertThat(decision.reasons()).containsExactly("new_recipient", "new_device");
    }

    @Test
    void withoutAScoreTheRulesStillDecide() {
        FraudDecision decision = engine(OptionalDouble.empty()).decide(with(1_000, false, false, 20, 0, 1));
        assertThat(decision.verdict()).isEqualTo(Verdict.BLOCK);
        assertThat(decision.score()).isNull();
        assertThat(new NoRiskScorer().score(normal())).isEmpty();
    }
}
