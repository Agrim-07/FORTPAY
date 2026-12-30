# Model card: FortPay risk model `fortpay-fraud-hgb-2` (part 5)

A **model card** is a one-page description of a machine-learning model: what it is for, what it was trained on, how
well it does and where it fails. Every number here comes from `model/metrics.json` (`python -m fraud_model.train`).

## What it does

Scores one wallet-to-wallet transfer between 0 (looks normal) and 1 (looks like fraud) from 11 signals the Java app
collects just before the transfer (`fraud_model/features.py`). FortPay asks for an authenticator code at a score of
0.5 or more and refuses at 0.85 or more. The Java rules (daily cap, velocity, big first payments, new devices,
amount spikes, the 24-hour hold after a refusal) still apply on top; the strictest verdict wins. If the model is
down or slow (over 300 ms), FortPay carries on with the rules alone and logs `FRAUD_SCORE_UNAVAILABLE`.

## Training data: SYNTHETIC

FortPay has no real fraud history. `fraud_model/synthetic.py` generates 120,000 transfers (seed 7) with 3% fraud in
three planted patterns: account takeover, mule velocity and authorised push-payment scams. It also plants honest
transfers that look odd: a new phone, travel, a first rent payment, a first-ever transfer, and bill splitting (several
small payments in one hour from a new phone). The model can only be as good as these made-up patterns are realistic.
**The scores below measure how well it learned the patterns we planted, not how it would do on real fraud.** Real use
needs real labelled cases (playbook PB-03 says to feed every confirmed fraud back into training) and a re-check every
few months, because fraud changes.

## Results on the held-out 20% (24,000 transfers, 699 fraud)

| Measure | Gradient boosting (used) | Logistic regression (baseline) |
|---------|--------------------------|-------------------------------|
| ROC AUC | 0.9987 | 0.9929 |
| PR AUC (average precision) | 0.9715 | 0.8784 |
| At 0.5 (ask for a code): fraud caught (recall) | 86.6% | 71.1% |
| At 0.5: flags that were fraud (precision) | 95.9% | 85.2% |
| At 0.5: honest transfers flagged (false positive rate) | 0.11% | 0.37% |
| At 0.85 (refuse): recall / precision | 78.0% / 99.6% | 54.2% / 96.9% |
| Recall at 0.5: takeover / velocity / scam | 83.5% / 79.3% / 96.3% | 60.3% / 67.7% / 85.0% |

PR AUC matters more than ROC AUC here: with 3% fraud, a model can have a high ROC AUC and still bother many honest
users; PR AUC looks only at how clean the flagged set is.

Two fixed checks (in `tests/`): the tabletop TT-01 takeover (`contract/example-signals.json`) scores 0.938, and an
honest bill-splitting burst (4th small payment in an hour, new phone, known people) scores 0.194.

## History

- **v1 (`hgb-1`, 60,000 transfers):** the end-to-end latency run sent 4 small transfers per sender from a new
  device. v1 asked an honest sender for a code on the 4th one (score 0.68), because its training data had no honest
  bursts. v2 adds bill-splitting bursts to the honest data.
- **First v2 try:** with the bursts added, the tabletop takeover dropped to 0.19, so the model alone no longer
  stopped TT-01. Cause: generated takeovers took as little as 30% of a balance that was then raised to fit the
  amount, so many looked like honest first payments. The fix makes every takeover take 20-100% of the real balance.
- **Split attack (found with v1):** after the model refused a Rs 1,500 takeover transfer, the attacker sent Rs 500
  and Rs 100 instead, and both went through. A model alone can't fix that, so the Java side now holds the account
  for 24 hours after a refusal (`BlockHold`): every transfer in that time needs an authenticator code.

## Known limits

- Synthetic data (above). Near-perfect numbers on synthetic data are expected and prove little.
- Takeovers of accounts with no earlier payments are the hardest case: there is no "usual amount" to compare with,
  so the model leans on device, country, recipient and the share of the balance.
- No fairness review: the signals include country and hour of day, which can disadvantage travellers and night-shift
  workers. The step-up (authenticator code) rather than a hard block at 0.5 is the mitigation.
- The model file is a pickle (joblib): only the copy built into the image is ever loaded.
