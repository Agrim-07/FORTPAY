package dev.fortpay.fraud.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudRule;
import dev.fortpay.fraud.RuleHit;
import dev.fortpay.fraud.TransferSignals;
import dev.fortpay.fraud.Verdict;

/**
 * Part 5: a large payment from a device that has never sent a successful payment for this user. A stolen login code
 * or session is used from the attacker's own device. CHALLENGE from new-device-challenge-paise.
 */
@Component
public class NewDeviceRule implements FraudRule {

    private final long challengeFromPaise;

    public NewDeviceRule(FortPayProperties properties) {
        this.challengeFromPaise = properties.fraud().newDeviceChallengePaise();
    }

    @Override
    public Optional<RuleHit> check(TransferSignals signals) {
        return signals.deviceIsNew() && signals.amountPaise() >= challengeFromPaise
                ? Optional.of(new RuleHit("new_device", Verdict.CHALLENGE, "new device, " + signals.amountPaise() + " paise"))
                : Optional.empty();
    }
}
