"""Fraud check end to end (part 5), against your local Docker Compose stack:
1. tabletop TT-01 replayed: the same account takeover that sent Rs 1,500 in part 4, now with the fraud check;
2. what the check costs: transfer latency with the fraud check off, rules only, and rules + risk model.

    python fraud-model/e2e.py --mode replay              (stack running with the model, the default compose)
    python fraud-model/e2e.py --mode latency --label rules+model

Writes fraud-model/results/<mode>-<label>.json. LOCAL ONLY: reuses siem/simulate.py's helpers (localhost, Mailpit),
stages IPs with X-Forwarded-For (needs docker-compose.siem.yml's demo setting) and writes the victim's login history
(one older login row) into the database with docker compose exec, because "country is new" compares with logins
older than one hour and an honest test can't wait an hour.
"""
import argparse
import json
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "siem"))
import simulate as sim  # noqa: E402  (shared local-test helpers: API client, Mailpit, IP plan)

RESULTS = ROOT / "fraud-model" / "results"
SENDERS = 40
TRANSFERS_EACH = 4          # stays under the velocity rule (the 6th transfer in an hour is held)


def seed_home_logins(email: str, ip: str, days_ago: int) -> None:
    """Adds one older successful login (the audit table is append-only, so history is added, never edited)."""
    sql = ("INSERT INTO audit_events (at, user_id, event, ip, detail) "
           "SELECT now() - make_interval(days => :'days'::int), id, 'LOGIN_SUCCEEDED', :'ip', 'e2e.py history' "
           "FROM users WHERE email = :'email'")
    subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "fortpay", "-d",
                    "fortpay", "-v", f"email={email}", "-v", f"ip={ip}", "-v", f"days={days_ago}"], input=sql,
                   text=True, check=True, capture_output=True, cwd=ROOT)


def replay() -> dict:
    owner, email = sim.Client(sim.HARIDWAR), sim.new_email("priya")
    tokens = sim.register(owner, email)
    sim.top_up(owner, tokens["accessToken"], 500_000)
    seed_home_logins(email, sim.HARIDWAR, 30)               # she has logged in from Haridwar before
    mule = sim.new_email("mule")
    sim.register(sim.Client(sim.SAO_PAULO), mule)
    attacker = sim.Client(sim.FRANKFURT)
    stolen = sim.login(attacker, email)
    headers = {"X-Device-Id": "attacker-phone-" + uuid.uuid4().hex[:6]}
    attempts = []
    for amount in (150_000, 50_000, 10_000):                 # Rs 1,500 like TT-01, then smaller tries
        answer = attacker.http.post(f"{sim.API}/api/transfers", timeout=10, json={
            "toEmail": mule, "amountPaise": amount, "note": "rent"},
            headers=headers | {"Authorization": f"Bearer {stolen['accessToken']}", "Idempotency-Key": str(uuid.uuid4())})
        attempts.append({"amount_paise": amount, "status": answer.status_code, "error": answer.json().get("error")})
    owner_wallet = owner.get("/api/wallet", tokens["accessToken"]).json()
    return {"attempts": attempts, "victim_balance_paise_after": owner_wallet["balancePaise"]}


def latency(label: str) -> dict:
    people = []
    for i in range(SENDERS):
        client, email = sim.Client(f"203.0.113.{140 + i}"), sim.new_email(f"lat{i}")
        token = sim.register(client, email)["accessToken"]
        sim.top_up(client, token, 100_000)
        people.append((client, email, token))
    timings = []
    for i, (client, _email, token) in enumerate(people):
        friend = people[(i + 1) % SENDERS][1]
        for _ in range(TRANSFERS_EACH):
            started = time.perf_counter()
            answer = client.post("/api/transfers", {"toEmail": friend, "amountPaise": 1_000, "note": "lat"}, token,
                                 str(uuid.uuid4()))
            timings.append((time.perf_counter() - started) * 1000)
            assert answer.status_code == 201, answer.text
    timings.sort()
    return {"label": label, "transfers": len(timings), "p50_ms": round(statistics.median(timings), 1),
            "p95_ms": round(timings[int(len(timings) * 0.95) - 1], 1), "max_ms": round(timings[-1], 1)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mode", choices=("replay", "latency"), required=True)
    parser.add_argument("--label", default="rules+model")
    args = parser.parse_args()
    result = replay() if args.mode == "replay" else latency(args.label)
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{args.mode}-{args.label}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
