package dev.fortpay.fraud.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;
import dev.fortpay.fraud.FraudRule;
import dev.fortpay.fraud.RuleHit;
import dev.fortpay.fraud.TransferSignals;
import dev.fortpay.fraud.Verdict;

/**
 * Part 5: a large first payment to someone the sender has never paid. Mule accounts are, by definition, new
 * recipients, and scams ("pay this account to release your parcel") always are. CHALLENGE from
 * new-recipient-challenge-paise.
 */
@Component
public class NewRecipientRule implements FraudRule {

    private final long challengeFromPaise;

    public NewRecipientRule(FortPayProperties properties) {
        this.challengeFromPaise = properties.fraud().newRecipientChallengePaise();
    }

    @Override
    public Optional<RuleHit> check(TransferSignals signals) {
        return signals.recipientIsNew() && signals.amountPaise() >= challengeFromPaise
                ? Optional.of(new RuleHit("new_recipient", Verdict.CHALLENGE, "first payment of " + signals.amountPaise()))
                : Optional.empty();
    }
}
