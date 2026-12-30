"""SIEM end-to-end check (part 4): plays normal users and ten attacks against a local FortPay, then measures what
the alerter caught, how fast, and whether anything normal set off an alert.

Run (from the repo root, with the SIEM stack up: see siem/README.md):
    python siem/simulate.py --users 25
Needs: requests and pyotp (pip install -r siem/requirements-sim.txt), Docker (for scripts/grant-role.sh).
LOCAL ONLY: it stages source IPs with X-Forwarded-For, which only docker-compose.siem.yml trusts. It talks to
localhost and refuses any other host, so it can't be pointed at someone else's server by mistake.
"""
import argparse
import json
import random
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

import pyotp
import requests

API = "http://localhost:8080"
MAILPIT = "http://localhost:8025"
ELASTIC = "http://localhost:9200"
TIMEOUT = 10
CODE = re.compile(r"\b(\d{6})\b")

# IPs from the RFC 5737 documentation blocks, mapped to demo cities in src/main/resources/geo/demo-ranges.csv
MUMBAI, HARIDWAR, BENGALURU = "203.0.113.10", "203.0.113.70", "203.0.113.130"
FRANKFURT, ASHBURN, SAO_PAULO = "198.51.100.10", "198.51.100.140", "192.0.2.10"


def attacker_ip(prefix: str) -> str:
    """A fresh attacker address per run. Reusing one would hide the second run's alerts behind the first run's
    (the alerter deliberately alerts once per rule + IP per window, so an ongoing burst isn't reported 10 times)."""
    return f"{prefix}.{random.randint(200, 250)}"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Client:
    """One person (or attacker) using the API from one IP address."""

    def __init__(self, ip: str):
        self.ip = ip
        self.http = requests.Session()
        self.http.headers["X-Forwarded-For"] = ip

    def post(self, path, body=None, token=None, key=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if key:
            headers["Idempotency-Key"] = key
        return self.http.post(API + path, json=body, headers=headers, timeout=TIMEOUT)

    def get(self, path, token=None, params=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.http.get(API + path, headers=headers, params=params, timeout=TIMEOUT)


def latest_code(email: str) -> str:
    """Reads the newest login code sent to this address from Mailpit's API."""
    for _ in range(50):
        found = requests.get(f"{MAILPIT}/api/v1/search", params={"query": f"to:{email}"}, timeout=TIMEOUT).json()
        if found.get("messages"):
            message = requests.get(f"{MAILPIT}/api/v1/message/{found['messages'][0]['ID']}", timeout=TIMEOUT).json()
            return CODE.search(message["Text"]).group(1)
        time.sleep(0.2)
    raise RuntimeError(f"no login code arrived for {email}")


def clear_mail(email: str) -> None:
    requests.delete(f"{MAILPIT}/api/v1/search", params={"query": f"to:{email}"}, timeout=TIMEOUT)


def new_email(name: str) -> str:
    return f"{name}-{uuid.uuid4().hex[:8]}@sim.fortpay.local"


def register(client: Client, email: str) -> dict:
    client.post("/api/auth/register", {"email": email, "displayName": email.split("@")[0]})
    return verify(client, email)


def login(client: Client, email: str) -> dict:
    clear_mail(email)
    client.post("/api/auth/otp/request", {"email": email})
    return verify(client, email)


def verify(client: Client, email: str) -> dict:
    answer = client.post("/api/auth/otp/verify", {"email": email, "code": latest_code(email)})
    clear_mail(email)
    return answer.json()


def top_up(client: Client, token: str, paise: int) -> None:
    intent = client.post("/api/topups", {"amountPaise": paise}, token, str(uuid.uuid4())).json()
    client.post(f"/api/dev/gateway/capture/{intent['id']}", None, token)


def with_authenticator(client: Client, email: str, token: str) -> pyotp.TOTP:
    secret = client.post("/api/me/totp/setup", None, token).json()["secret"]
    totp = pyotp.TOTP(secret)
    client.post("/api/me/totp/enable", {"code": totp.now()}, token)
    return totp


def login_with_authenticator(client: Client, email: str, totp: pyotp.TOTP) -> dict:
    step1 = login(client, email)
    time.sleep(31 - time.time() % 30)    # wait for a fresh 30 s step: the last code was used to enable it
    return client.post("/api/auth/mfa/verify", {"mfaToken": step1["mfaToken"], "code": totp.now()}).json()


def grant(email: str, role: str) -> None:
    subprocess.run(["./scripts/grant-role.sh", email, role], check=True, capture_output=True)


# ---------------------------------------------------------------- normal traffic (should cause NO alerts)

def normal_users(count: int) -> int:
    """Each user registers, adds money, sends money, checks the wallet and refreshes once. Returns requests made."""
    people = []
    for i in range(count):
        client = Client(f"203.0.113.{20 + i}")   # one home IP each (all in India), like real users

        email = new_email(f"user{i}")
        people.append((client, email, register(client, email)))
    requests_made = count * 2
    for i, (client, _email, tokens) in enumerate(people):
        top_up(client, tokens["accessToken"], 50_000)
        receiver = people[(i + 1) % count][1]
        client.post("/api/transfers", {"toEmail": receiver, "amountPaise": 1_000, "note": "chai"},
                    tokens["accessToken"], str(uuid.uuid4()))
        client.get("/api/wallet", tokens["accessToken"])
        client.post("/api/auth/token/refresh", {"refreshToken": tokens["refreshToken"]})
        if i % 5 == 0:                    # a few honest typos
            client.post("/api/auth/otp/verify", {"email": _email, "code": "000000"})
        requests_made += 6
    return requests_made


# ---------------------------------------------------------------- the attacks (each should cause ONE alert)

def otp_bruteforce():
    attacker, victims = Client(attacker_ip("198.51.100")), []
    for i in range(3):
        email = new_email(f"bf{i}")
        register(Client(MUMBAI), email)
        victims.append(email)
    for n in range(12):
        attacker.post("/api/auth/otp/verify", {"email": victims[n % 3], "code": f"{n:06d}"})


def mfa_bruteforce():
    owner, email = Client(HARIDWAR), new_email("mfa")
    totp = with_authenticator(owner, email, register(owner, email)["accessToken"])
    attacker = Client(attacker_ip("192.0.2"))
    for _ in range(2):
        clear_mail(email)
        attacker.post("/api/auth/otp/request", {"email": email})
        step1 = verify(attacker, email)
        for n in range(3):
            code = f"{(int(totp.now()) + 1 + n) % 1_000_000:06d}"
            attacker.post("/api/auth/mfa/verify", {"mfaToken": step1["mfaToken"], "code": code})


def impossible_travel():
    email = new_email("traveller")
    register(Client(MUMBAI), email)
    login(Client(FRANKFURT), email)


def refresh_reuse():
    client, email = Client(BENGALURU), new_email("reuse")
    stolen = register(client, email)["refreshToken"]
    client.post("/api/auth/token/refresh", {"refreshToken": stolen})
    Client(ASHBURN).post("/api/auth/token/refresh", {"refreshToken": stolen})


def token_burst():
    scanner = Client(attacker_ip("198.51.100"))
    for n in range(35):
        scanner.get("/api/wallet", token=f"eyJhbGciOiJIUzI1NiJ9.e30.forged{n}")


def privilege_change(admin):
    client, email = Client(MUMBAI), new_email("promoted")
    register(client, email)
    target = admin["client"].get("/api/ops/users", admin["token"], {"email": email}).json()
    admin["client"].http.put(f"{API}/api/ops/users/{target['id']}/role", json={"role": "SUPPORT"},
                             headers={"Authorization": f"Bearer {admin['token']}"}, timeout=TIMEOUT)


def mass_refund():
    shopper, shop = Client(MUMBAI), Client(HARIDWAR)
    shopper_email, shop_email = new_email("shopper"), new_email("shop")
    buyer = register(shopper, shopper_email)["accessToken"]
    seller = register(shop, shop_email)["accessToken"]
    top_up(shopper, buyer, 100_000)
    transfers = [shopper.post("/api/transfers", {"toEmail": shop_email, "amountPaise": 2_000, "note": "order"},
                              buyer, str(uuid.uuid4())).json()["transferId"] for _ in range(6)]
    for transfer_id in transfers:
        shop.post(f"/api/transfers/{transfer_id}/refunds", {"amountPaise": 2_000, "note": "refund"}, seller,
                  str(uuid.uuid4()))


def webhook_forgery():
    forger = Client(attacker_ip("192.0.2"))
    for n in range(6):
        forger.http.post(f"{API}/api/webhooks/gateway", data=json.dumps({"id": f"evt_fake{n}"}),
                         headers={"Content-Type": "application/json", "X-FortPay-Signature": "t=1,v1=00"},
                         timeout=TIMEOUT)


def ops_probe():
    client, email = Client(BENGALURU), new_email("prober")
    token = register(client, email)["accessToken"]
    client.get("/api/ops/audit", token)


def frozen_activity(admin):
    victim_client, email = Client(MUMBAI), new_email("frozen")
    register(victim_client, email)
    target = admin["client"].get("/api/ops/users", admin["token"], {"email": email}).json()
    admin["client"].post(f"/api/ops/users/{target['id']}/freeze", {"reason": "simulated ATO"}, admin["token"])
    clear_mail(email)
    attacker = Client(SAO_PAULO)
    attacker.post("/api/auth/otp/request", {"email": email})
    attacker.post("/api/auth/otp/verify", {"email": email, "code": latest_code(email)})


EXPECTED = {   # attack -> words in the title of the rule that should fire
    "otp_bruteforce": "login code brute force",
    "mfa_bruteforce": "authenticator code guessing",
    "impossible_travel": "impossible travel",
    "refresh_reuse": "refresh token used twice",
    "token_burst": "rejected access tokens",
    "privilege_change": "privilege change",
    "mass_refund": "mass refund",
    "webhook_forgery": "forged payment webhooks",
    "ops_probe": "probing the ops API",
    "frozen_activity": "frozen account still being used",
}


def make_admin() -> dict:
    client, email = Client(HARIDWAR), new_email("soc-admin")
    tokens = register(client, email)
    totp = with_authenticator(client, email, tokens["accessToken"])
    grant(email, "ADMIN")
    return {"client": client, "token": login_with_authenticator(client, email, totp)["accessToken"]}


def alerts_since(started: str) -> list[dict]:
    body = {"size": 500, "sort": [{"@timestamp": "asc"}], "query": {"range": {"@timestamp": {"gte": started}}}}
    answer = requests.post(f"{ELASTIC}/fortpay-alerts/_search?ignore_unavailable=true", json=body, timeout=TIMEOUT)
    return [hit["_source"] for hit in answer.json().get("hits", {}).get("hits", [])]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--users", type=int, default=25, choices=range(1, 231), metavar="1-230",
                        help="normal users to simulate first")
    parser.add_argument("--wait", type=int, default=150, help="seconds to wait for alerts after the attacks")
    parser.add_argument("--out", default="siem/results/simulation-latest.json")
    args = parser.parse_args()
    if urlparse(API).hostname != "localhost":
        sys.exit("simulate.py only runs against localhost")

    started = now_iso()
    print(f"{args.users} normal users...", flush=True)
    normal_requests = normal_users(args.users)
    time.sleep(70)                        # let at least two alerter runs see the normal traffic on its own
    normal_alerts = alerts_since(started)

    admin = make_admin()
    attack_times = {}
    for name in EXPECTED:
        print("attack:", name, flush=True)
        attack_times[name] = now_iso()
        attack = globals()[name]
        attack(admin) if name in ("privilege_change", "frozen_activity") else attack()

    deadline, caught = time.time() + args.wait, {}
    while time.time() < deadline and len(caught) < len(EXPECTED):
        time.sleep(5)
        for alert in alerts_since(started):
            for name, words in EXPECTED.items():
                if name not in caught and words.lower() in alert["rule"]["name"].lower():
                    delay = (datetime.fromisoformat(alert["@timestamp"]) - datetime.fromisoformat(attack_times[name]))
                    caught[name] = {"rule": alert["rule"]["name"], "delay_seconds": round(delay.total_seconds(), 1),
                                    "techniques": alert["threat"]["technique"]["id"], "notes": alert.get("notes", {})}
    all_alerts = alerts_since(started)
    expected_titles = [w.lower() for w in EXPECTED.values()]
    unexpected = [a["rule"]["name"] for a in all_alerts
                  if not any(w in a["rule"]["name"].lower() for w in expected_titles)]
    result = {
        "run_at": started,
        "normal_users": args.users,
        "normal_requests": normal_requests,
        "alerts_during_normal_traffic": [a["rule"]["name"] for a in normal_alerts],
        "attacks": len(EXPECTED),
        "detected": caught,
        "missed": [name for name in EXPECTED if name not in caught],
        "alerts_total": len(all_alerts),
        "alerts_not_from_an_attack": unexpected,
    }
    with open(args.out, "w", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
