# FortPay risk model (part 5)

A small Python service that gives every transfer a fraud score from 0 to 1. The Java app (`dev.fortpay.fraud`) calls
it just before money moves, together with its own five rules, and picks the strictest answer:

| Score | What FortPay does |
|-------|-------------------|
| under 0.5 | allow (unless a rule says otherwise) |
| 0.5 to 0.85 | hold the transfer until the user sends an authenticator code (`X-Step-Up-Code`) |
| 0.85 or more | refuse (`transfer_blocked`), and ask for a code on every transfer for 24 hours |

If this service is slow (over 300 ms) or down, FortPay keeps going on the rules alone and logs
`FRAUD_SCORE_UNAVAILABLE` (the SIEM alerts after 3 in 5 minutes). That is a deliberate choice: a payments app that
stops all payments whenever the model hiccups gets switched off by its own users.

**Read [model/MODEL-CARD.md](model/MODEL-CARD.md) first:** the training data is synthetic, so the model's numbers
show it learned the planted patterns, not that it catches real fraud.

## Files

| Path | What it is |
|------|------------|
| `contract/example-signals.json` | One request body with all 11 signals. The Java test `HttpRiskScorerTest` and the Python tests both read it, so the two sides can't drift apart. |
| `fraud_model/features.py` | The 11 signals, their order, and validation (pydantic: unknown fields and impossible values are refused with 422). |
| `fraud_model/synthetic.py` | Makes the training data: honest transfers (including odd-but-honest ones) and three fraud patterns: account takeover, mule velocity, push-payment scams. |
| `fraud_model/train.py` | Trains gradient boosting and a logistic regression baseline on 80%, scores both on the other 20%, writes `model/model.joblib` and `model/metrics.json`. |
| `fraud_model/service.py` | FastAPI: `POST /score`, `GET /health`. Loads only the model file built into the image. |
| `e2e.py` | Against the running Compose stack: replays tabletop TT-01, and measures transfer latency. |
| `results/` | The JSON written by `e2e.py` on the build machine. |
| `tests/` | 14 pytest tests: features, training, service. |

## Run it

```bash
pip install -r requirements-dev.txt
python -m pytest -q tests                 # also trains a small model, a few seconds
python -m fraud_model.train               # retrain on 120,000 synthetic transfers
uvicorn fraud_model.service:app --port 8000
curl -s localhost:8000/score -H 'Content-Type: application/json' -d @contract/example-signals.json
```

In Docker Compose it starts with the app (`docker compose up --build`) and is reachable only inside the Compose
network (no published port).

## The 11 signals

`amountPaise`, `balancePaise`, `amountToBalance`, `transfersLastHour`, `amountLast24hPaise`, `recipientIsNew`,
`amountToMedian` (1.0 when there is no history), `accountAgeDays`, `deviceIsNew`, `countryIsNew` (compared with
logins older than one hour, so the attacker's own login doesn't count), `hourIst` (hour of day in India).

## Why gradient boosting

Fraud signals interact: a new device alone is normal (people change phones), a new device plus a new country plus a
payment of most of the balance to someone new is a takeover. Trees learn those combinations; logistic regression
adds the signals up one by one. On the same data the baseline catches 71% of fraud at 0.5 against 87% for gradient
boosting, with three times the honest transfers flagged (`model/metrics.json`).
