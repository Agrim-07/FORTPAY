package dev.fortpay.fraud;

/**
 * Part 5: the facts about one transfer that the fraud rules and the risk model look at ("features" in machine-learning
 * words). Computed by SignalCollector from the database just before the transfer, never sent by the client.
 * Fits in: the same 11 fields, with the same JSON names, are what the Python risk model was trained on
 * (fraud-model/fraud_model/features.py); fraud-model/contract/example-signals.json pins the names on both sides.
 *
 * @param amountPaise        this transfer
 * @param balancePaise       the sender's balance before it
 * @param amountToBalance    amount / balance (1.0 = emptying the wallet)
 * @param transfersLastHour  transfers the sender made in the last hour, not counting this one
 * @param amountLast24hPaise what the sender sent in the last 24 hours, not counting this one
 * @param recipientIsNew     the sender has never paid this recipient before
 * @param amountToMedian     amount / the median of the sender's last 20 transfers (1.0 when there is no history)
 * @param accountAgeDays     days since the sender registered
 * @param deviceIsNew        the X-Device-Id is missing or has never sent a successful transfer for this user
 * @param countryIsNew       this request's country differs from every country the user logged in from before
 * @param hourIst            hour of day in India (0 to 23); night-time transfers are a weak fraud signal
 */
public record TransferSignals(long amountPaise, long balancePaise, double amountToBalance, int transfersLastHour,
        long amountLast24hPaise, boolean recipientIsNew, double amountToMedian, double accountAgeDays,
        boolean deviceIsNew, boolean countryIsNew, int hourIst) {
}
