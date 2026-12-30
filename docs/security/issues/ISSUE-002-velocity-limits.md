# ISSUE-002 (High, T21): No velocity or fraud limits on transfers — CLOSED in part 5

**Risk:** L2 x I3 = 6 (High). After an account takeover, a wallet can be emptied in seconds (only a per-transfer cap exists).
**Fix (Module 5, fraud):** daily total limit per user, a cooling-off period for new recipients, step-up MFA above a
threshold, and the rules engine + ML score from the FortPay plan.
**Done when:** tests show a burst of transfers to a new recipient is blocked or challenged.

## Closed (part 5, 29 Dec 2026)

- `dev.fortpay.fraud`: five rules (daily total Rs 1,00,000; 6 transfers an hour asks for a code, 15 refuses; a first
  payment of Rs 2,000+ to someone new; Rs 2,000+ from a new device; 5x the usual amount) plus the risk model's score.
  The strictest verdict wins.
- Step-up: a "challenge" needs a code from an authenticator app that has been set up for at least 24 hours, so a
  thief who adds their own authenticator after taking over the account can't pass it.
- After a refusal, every transfer for 24 hours needs a code (`BlockHold`), so an attacker can't split the money into
  small payments.
- Proof: `FraudFlowTest` (7 tests, including a velocity burst and the split attack) and the end-to-end replay of
  tabletop TT-01 (`fraud-model/results/replay-rules+model.json`: all three attacker transfers refused, victim balance
  unchanged).
