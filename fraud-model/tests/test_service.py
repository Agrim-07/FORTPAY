"""The HTTP service with the trained model (model/model.joblib, committed): scores, validation and health."""
import json
from pathlib import Path

from fastapi.testclient import TestClient

from fraud_model.service import app

EXAMPLE = json.loads((Path(__file__).resolve().parents[1] / "contract" / "example-signals.json").read_text())
NORMAL = EXAMPLE | {"recipientIsNew": False, "deviceIsNew": False, "countryIsNew": False, "hourIst": 15,
                    "amountToBalance": 0.1, "amountPaise": 50_000}
# An honest sender splitting a bill: 4th small payment this hour, from a new phone, to people they know.
BILL_SPLIT = {"amountPaise": 1_000, "balancePaise": 100_000, "amountToBalance": 0.01, "transfersLastHour": 3,
              "amountLast24hPaise": 3_000, "recipientIsNew": False, "amountToMedian": 1.0, "accountAgeDays": 0.01,
              "deviceIsNew": True, "countryIsNew": False, "hourIst": 9}


def test_a_takeover_shaped_transfer_scores_high_and_a_normal_one_low():
    with TestClient(app) as client:
        takeover = client.post("/score", json=EXAMPLE).json()
        normal = client.post("/score", json=NORMAL).json()
    assert takeover["score"] >= 0.5 > normal["score"]
    assert takeover["modelVersion"] == "fortpay-fraud-hgb-2"


def test_an_honest_bill_split_is_not_challenged():
    with TestClient(app) as client:
        assert client.post("/score", json=BILL_SPLIT).json()["score"] < 0.5


def test_bad_input_gets_422_not_a_score():
    with TestClient(app) as client:
        assert client.post("/score", json=EXAMPLE | {"hourIst": 99}).status_code == 422
        assert client.post("/score", json={"amountPaise": 1}).status_code == 422


def test_health():
    with TestClient(app) as client:
        assert client.get("/health").json() == {"status": "up"}
