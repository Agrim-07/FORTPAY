"""Synthetic transfers with planted fraud patterns (part 5). FortPay has no real fraud history, so we generate it.

Genuine transfers: amounts near the user's own usual amount, mostly to people paid before, from a known device and the
user's home country, in the daytime. Three fraud patterns, taken from how wallet fraud is usually described:
- account takeover: a new device, often a new country, a new recipient, a big share of the balance (tabletop TT-01);
- mule fan-out / velocity: many transfers in an hour, often to new recipients;
- authorised push-payment scam: the real user on their own phone, tricked into one unusually large payment to a new
  recipient (so device and country look normal; only amount and recipient give it away).
A sender with no earlier transfers has amountToMedian = 1.0 exactly (Java's SignalCollector uses the amount itself
as the "usual" amount), for genuine first payments and for takeovers of accounts that never paid anyone alike.
Some genuine transfers are made to look risky on purpose (new phone, first rent payment, travel abroad), so the model
can't learn "any new device = fraud". Version 2 also adds honest bursts (splitting a bill: several small payments in an
hour to people paid before): version 1 had none, and fraud-model/e2e.py showed it challenging an honest user's 4th
small payment in an hour (model card, "History"). Everything is driven by one seed: same seed, same data.
"""
from dataclasses import dataclass

import numpy as np

from .features import FEATURES

FRAUD_SHARE = 0.03
PATTERNS = ("takeover", "velocity", "scam")
NO_HISTORY_SHARE = 0.1          # genuine senders making their first transfer
HONEST_BURST_SHARE = 0.04       # genuine senders paying several people in an hour (bill splitting)
TAKEOVER_NO_HISTORY_SHARE = 0.35   # taken-over accounts that never paid anyone before (like tabletop TT-01's victim)


@dataclass(frozen=True)
class Dataset:
    rows: np.ndarray        # shape (n, 11), columns in FEATURES order
    labels: np.ndarray      # 1 = fraud
    patterns: np.ndarray    # "genuine" or one of PATTERNS


def generate(n: int, seed: int = 7) -> Dataset:
    rng = np.random.default_rng(seed)
    is_fraud = rng.random(n) < FRAUD_SHARE
    pattern = np.where(is_fraud, rng.choice(PATTERNS, size=n), "genuine")
    rows = np.array([_row(rng, p) for p in pattern])
    return Dataset(rows, is_fraud.astype(int), pattern)


def _row(rng: np.random.Generator, pattern: str) -> list[float]:
    usual = rng.lognormal(mean=np.log(80_000), sigma=0.9)          # this user's usual payment, around Rs 800
    balance = usual * rng.uniform(3, 40)
    signals = {
        "amountToMedian": 1.0 if rng.random() < NO_HISTORY_SHARE else rng.lognormal(0, 0.45),
        "transfersLastHour": rng.poisson(0.3),
        "recipientIsNew": rng.random() < 0.15, "accountAgeDays": rng.uniform(1, 900),
        "deviceIsNew": rng.random() < 0.04, "countryIsNew": rng.random() < 0.02,
        "hourIst": int(np.clip(rng.normal(14, 4), 0, 23)),
    }
    if pattern == "takeover":
        signals |= {"deviceIsNew": rng.random() < 0.85, "countryIsNew": rng.random() < 0.5, "recipientIsNew": rng.random() < 0.95,
                    "amountToMedian": 1.0 if rng.random() < TAKEOVER_NO_HISTORY_SHARE else rng.uniform(1, 8),
                    "hourIst": int(rng.integers(0, 24))}
    elif pattern == "velocity":
        signals |= {"transfersLastHour": int(rng.integers(3, 13)), "recipientIsNew": rng.random() < 0.7,
                    "amountToMedian": rng.uniform(0.3, 2), "deviceIsNew": rng.random() < 0.4}
    elif pattern == "scam":
        signals |= {"amountToMedian": rng.uniform(4, 40), "recipientIsNew": rng.random() < 0.9}
    elif rng.random() < HONEST_BURST_SHARE:                        # honest burst: small payments, mostly known people
        signals |= {"transfersLastHour": int(rng.integers(2, 7)), "amountToMedian": rng.uniform(0.1, 1.2),
                    "recipientIsNew": rng.random() < 0.2, "deviceIsNew": rng.random() < 0.1}
    elif rng.random() < 0.05:                                       # honest but unusual: new phone, rent, travel
        signals |= {"deviceIsNew": True, "recipientIsNew": rng.random() < 0.5, "countryIsNew": rng.random() < 0.1,
                    "amountToMedian": rng.uniform(1, 6)}
    amount = max(100.0, usual * signals["amountToMedian"])
    if pattern == "takeover":
        amount = max(amount, balance * rng.uniform(0.2, 1.0))  # takeovers take a big share of the wallet
    balance = max(balance, amount)
    values = signals | {"amountPaise": round(amount), "balancePaise": round(balance),
                        "amountToBalance": amount / balance,
                        "amountLast24hPaise": round(usual * signals["transfersLastHour"] * rng.uniform(0.5, 2))}
    return [float(values[name]) for name in FEATURES]
