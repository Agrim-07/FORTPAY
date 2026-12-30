# PB-03: Fraud spike

**Starts when:** money is moving in an unusual pattern: `FortPay mass refund from one account`; many transfers to
new recipients; a merchant or customer reports unexpected refunds or payments; the alerts `FortPay fraud engine
refused many transfers` (5+ refusals in 10 minutes), `FortPay step-up code guessing` (3+ wrong codes for one user in
10 minutes) or `FortPay risk model outage` (the model failed 3+ times in 5 minutes, so only the rules are running).
**Severity:** SEV-1 while money keeps leaving; SEV-2 once contained.
**MITRE ATT&CK:** T1657 Financial Theft.

## 1. Detect and analyse

1. Which accounts send, which receive? Kibana: `event.action:(TRANSFER_SENT OR REFUND_SENT)`, last hour, split by
   `user.id`. A fan-out (one sender, many new receivers) is a cash-out; a fan-in (many senders, one receiver) is a mule
   collecting.
2. For each top sender, check whether the login before the spike was normal (PB-01 step 1). A fraud spike is very
   often many account takeovers at once (credential stuffing against the email provider).
3. Kibana: `event.action:(FRAUD_BLOCKED OR FRAUD_CHALLENGED OR STEP_UP_FAILED)`. The event's `fortpay.detail`
   names the rules that fired (for example `score=0.91 reasons=new_device;velocity`); the user is never told which.
4. Are refunds going back to the original payers? A merchant refunding a cancelled event looks the same as theft;
   the difference is who receives.

## 2. Contain

1. Freeze the accounts that are sending (`POST /api/ops/users/<id>/freeze`), then the receiving accounts that only
   appeared during the spike.
2. If many accounts are involved, lower the money limits for everyone for a while: set
   `FORTPAY_LIMITS_MONEYREQUESTSPERMINUTE` (default 30) and `FORTPAY_LIMITS_MAXTRANSFERPAISE` lower and restart.
   Or make the fraud engine stricter: lower `FORTPAY_FRAUD_SCORECHALLENGE` (default 0.5) or
   `FORTPAY_FRAUD_CHALLENGETRANSFERSPERHOUR` (default 6). This hurts honest users, so write down when to undo it.
3. If the alert was the model outage, check the `fraud-model` container (`docker compose logs fraud-model`). FortPay
   keeps running on the rules alone ("fail open"), so this is SEV-3 unless a spike happens at the same time.
4. Tell the gateway's risk team if card top-ups are involved (stolen cards).

## 3. Eradicate and recover

1. Account takeovers inside the spike: run PB-01 for each.
2. Reverse what can be reversed (frozen mule balances) with correcting ledger entries; record each with the incident
   number in the note.
3. Restore the normal limits.

## 4. Learn

Feed every confirmed fraud case into the fraud engine's training data (`fraud-model/fraud_model/synthetic.py` is
where the planted patterns live today; real cases replace them), retrain (`python -m fraud_model.train`), compare
`model/metrics.json` with the last version, and check which rule or model score would have caught it earlier.
