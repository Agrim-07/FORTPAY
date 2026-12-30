"""Part 8: checks the compliance controls against the running app (Docker Compose, dev profile, fake gateway).

    docker compose up -d --build --wait
    python compliance/live_check.py            (writes compliance/results/live-check.json)

Each check is one thing a reviewer would ask ("can a card number get in?", "does closing really wipe the person?"),
done the way a customer's app would, over HTTP. Prints one line per check and exits 1 if any fails.
LOCAL ONLY: refuses any host but localhost. Needs siem/requirements-sim.txt (requests, pyotp).
"""

import json
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "siem"))
import simulate as sim  # noqa: E402  (needs the path line above)

HERE = Path(__file__).resolve().parent
TEST_CARD = "4242 4242 4242 4242"  # Visa's public test number: never a real card


def check(name: str, passed: bool, observed: str) -> dict:
    print(("PASS " if passed else "FAIL ") + name + ": " + observed)
    return {"check": name, "passed": passed, "observed": observed}


def audit_lines() -> str:
    """The app container's audit log file (what Filebeat ships to the SIEM)."""
    command = ["docker", "compose", "exec", "-T", "app", "cat", "logs/audit.json"]
    return subprocess.run(command, capture_output=True, text=True, check=False).stdout


def main() -> None:
    asha, ravi = sim.Client("203.0.113.81"), sim.Client("203.0.113.82")
    asha_email, ravi_email = sim.new_email("asha"), sim.new_email("ravi")
    asha_token = sim.register(asha, asha_email)["accessToken"]
    sim.register(ravi, ravi_email)
    sim.top_up(asha, asha_token, 10_000)
    results = []

    refused = asha.post(
        "/api/transfers", {"toEmail": ravi_email, "amountPaise": 100, "note": f"card {TEST_CARD}"}, asha_token, str(uuid.uuid4())
    )
    results.append(
        check(
            "card number in a transfer note is refused",
            refused.status_code == 400,
            f"HTTP {refused.status_code} {refused.json().get('error')}",
        )
    )
    logs = audit_lines()
    results.append(
        check(
            "the refusal is logged without the number",
            "CARD_DATA_REFUSED" in logs and "4242424242424242" not in logs and TEST_CARD not in logs,
            "CARD_DATA_REFUSED in the audit log, digits absent",
        )
    )

    card = asha.post("/api/cards", {"paymentMethod": "pm_card_visa"}, asha_token)
    body = card.json()
    results.append(
        check(
            "a saved card is a token, shown as brand + last 4",
            card.status_code == 201 and body.get("last4") == "4242" and "pm_card" not in card.text,
            f"HTTP {card.status_code} brand={body.get('brand')} last4={body.get('last4')}",
        )
    )
    topup = asha.post("/api/topups", {"amountPaise": 5_000, "cardId": body.get("id")}, asha_token, str(uuid.uuid4()))
    results.append(check("a top-up can use the saved card", topup.status_code == 201, f"HTTP {topup.status_code}"))
    asha.post(f"/api/dev/gateway/capture/{topup.json()['id']}", None, asha_token)  # the fake gateway's webhook

    export = asha.get("/api/me/export", asha_token).json()
    results.append(
        check(
            "the export holds the customer's data",
            export["profile"]["email"] == asha_email and len(export["transactions"]) >= 2,
            f"{len(export['transactions'])} transactions, "
            f"{len(export['auditTrail'])} audit rows, {len(export['savedCards'])} saved card",
        )
    )

    refused_close = asha.post("/api/me/close", {"confirmEmail": asha_email}, asha_token)
    results.append(
        check(
            "closing with money left is refused",
            refused_close.status_code == 409,
            f"HTTP {refused_close.status_code} {refused_close.json().get('error')}",
        )
    )

    # A second customer with an empty wallet closes. (Emptying a funded wallet in one go to someone new looks like an
    # account takeover to the part-5 fraud engine, which asks for an authenticator code: correct, and not what this
    # check is about.)
    neha = sim.Client("203.0.113.83")
    neha_email = sim.new_email("neha")
    neha_token = sim.register(neha, neha_email)["accessToken"]
    closed = neha.post("/api/me/close", {"confirmEmail": neha_email}, neha_token)
    after = neha.get("/api/wallet", neha_token)
    paid = asha.post("/api/transfers", {"toEmail": neha_email, "amountPaise": 100, "note": "hi"}, asha_token, str(uuid.uuid4()))
    results.append(
        check(
            "closing ends every session and nobody can pay the closed account",
            closed.status_code == 204 and after.status_code == 401 and paid.status_code == 404,
            f"close HTTP {closed.status_code}, wallet then HTTP {after.status_code}, "
            f"payment to the old email HTTP {paid.status_code}",
        )
    )

    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "live-check.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    sys.exit(0 if all(r["passed"] for r in results) else 1)


if __name__ == "__main__":
    if not sim.API.startswith("http://localhost"):
        sys.exit("live_check.py only runs against localhost")
    main()
