package dev.fortpay.fraud.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudRule;
import dev.fortpay.fraud.RuleHit;
import dev.fortpay.fraud.TransferSignals;
import dev.fortpay.fraud.Verdict;

/**
 * Part 5: a hard cap on what one user can send in 24 hours (fortpay.fraud.daily-limit-paise). Even a perfect step-up
 * can't pass this: it limits the worst case of a taken-over account to one day's limit. BLOCK.
 */
@Component
public class DailyLimitRule implements FraudRule {

    private final long dailyLimitPaise;

    public DailyLimitRule(FortPayProperties properties) {
        this.dailyLimitPaise = properties.fraud().dailyLimitPaise();
    }

    @Override
    public Optional<RuleHit> check(TransferSignals signals) {
        long total = signals.amountLast24hPaise() + signals.amountPaise();
        return total > dailyLimitPaise
                ? Optional.of(new RuleHit("daily_limit", Verdict.BLOCK, total + " paise in 24 h > " + dailyLimitPaise))
                : Optional.empty();
    }
}
