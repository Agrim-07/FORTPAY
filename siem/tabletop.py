"""Tabletop exercise TT-01 (part 4), played for real against the local stack: an account takeover from detection to
recovery, following playbook PB-01 step by step with the ops API. Writes a timeline (siem/results/tabletop-01.json)
that docs/security/playbooks/TABLETOP-01-account-takeover.md is written from.

Run after the SIEM stack is up (siem/README.md):  python siem/tabletop.py
LOCAL ONLY, like simulate.py (it reuses simulate.py's helpers).
"""
import json
import time
import uuid

import requests

import simulate as sim

TIMEOUT = 10
ALERT_WAIT_SECONDS = 120


class Timeline:
    def __init__(self):
        self.started = time.monotonic()
        self.steps = []

    def log(self, who: str, what: str, **facts) -> None:
        entry = {"t_seconds": round(time.monotonic() - self.started, 1), "at": sim.now_iso(), "who": who, "what": what}
        self.steps.append(entry | facts)
        print(f"+{entry['t_seconds']:6.1f}s  {who:9} {what} {facts if facts else ''}", flush=True)


def wait_for_alert(words: str, since: str) -> dict:
    deadline = time.time() + ALERT_WAIT_SECONDS
    while time.time() < deadline:
        for alert in sim.alerts_since(since):
            if words in alert["rule"]["name"].lower():
                return alert
        time.sleep(2)
    raise RuntimeError(f"no '{words}' alert within {ALERT_WAIT_SECONDS} s")


def main() -> None:
    timeline = Timeline()
    owner, email = sim.Client(sim.HARIDWAR), sim.new_email("priya")
    owner_tokens = sim.register(owner, email)
    sim.top_up(owner, owner_tokens["accessToken"], 500_000)
    mule_email = sim.new_email("mule")
    sim.register(sim.Client(sim.SAO_PAULO), mule_email)
    admin = sim.make_admin()
    timeline.log("setup", "victim has Rs 5,000; a responder admin is logged in with an authenticator code")

    since = sim.now_iso()
    attacker = sim.Client(sim.FRANKFURT)
    stolen = sim.login(attacker, email)              # the attacker can read the victim's inbox (phished mail password)
    timeline.log("attacker", "logs in from Frankfurt with a login code read from the victim's inbox")
    sent = attacker.post("/api/transfers", {"toEmail": mule_email, "amountPaise": 150_000, "note": "rent"},
                         stolen["accessToken"], str(uuid.uuid4()))
    timeline.log("attacker", "sends Rs 1,500 to a mule account", status=sent.status_code)

    alert = wait_for_alert("impossible travel", since)
    timeline.log("SIEM", "alert emailed: " + alert["rule"]["name"], notes=alert.get("notes", {}))

    ops, token = admin["client"], admin["token"]
    user = ops.get("/api/ops/users", token, {"email": email}).json()
    trail = ops.get("/api/ops/audit", token, {"userId": user["id"]}).json()["events"]
    timeline.log("responder", "PB-01 step 1 triage: reads the account's audit trail",
                 events=[f"{e['event']} ip={e['ip']}" for e in reversed(trail)])

    frozen = ops.post(f"/api/ops/users/{user['id']}/freeze", {"reason": "TT-01 suspected ATO"}, token).json()
    timeline.log("responder", "PB-01 step 2 contain: freezes the account (ends every session)",
                 frozen_at=frozen["frozenAt"])
    again = attacker.post("/api/transfers", {"toEmail": mule_email, "amountPaise": 150_000, "note": "rent2"},
                          stolen["accessToken"], str(uuid.uuid4()))
    relogin = sim.login(attacker, email)
    timeline.log("attacker", "tries again: second transfer and a fresh login", transfer_status=again.status_code,
                 login_error=relogin.get("error"))

    blocked = wait_for_alert("frozen account still being used", since)
    timeline.log("SIEM", "alert emailed: " + blocked["rule"]["name"])

    wallet = requests.get(f"{sim.API}/api/wallet", headers={"Authorization": f"Bearer {owner_tokens['accessToken']}"},
                          timeout=TIMEOUT)
    timeline.log("responder", "PB-01 step 3 verify: the owner's own old session is dead too",
                 owner_wallet_status=wallet.status_code)
    ops.post(f"/api/ops/users/{user['id']}/unfreeze", None, token)
    try:
        back = sim.login(owner, email)
        timeline.log("responder", "PB-01 step 5 recover: owner verified by phone; account unfrozen; owner logs in",
                     owner_logged_in="accessToken" in back)
    except RuntimeError:
        # Found by this exercise: the attacker's two code requests count against the email's cap (3 per 15 minutes),
        # so the real owner gets no code until the window passes (ISSUE-015).
        timeline.log("responder", "PB-01 step 5 recover: account unfrozen, but the owner gets NO login code",
                     reason="login-code cap: 3 requests per 15 min per email, the attacker used 2 of them")

    with open("siem/results/tabletop-01.json", "w", encoding="utf-8") as out:
        json.dump(timeline.steps, out, indent=2)


if __name__ == "__main__":
    main()
