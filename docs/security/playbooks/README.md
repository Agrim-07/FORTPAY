# Incident playbooks (part 4, Module 5)

A **playbook** is a checklist written before an incident, so the person on call doesn't have to invent the steps while
money is moving. Each one follows the NIST SP 800-61 incident life cycle: **detect and analyse, contain, eradicate,
recover, learn**. Every step names the exact FortPay tool to use (an ops API call, a Kibana search, a script).

| Playbook | Starts when | Main alerts (siem/rules/) |
|----------|-------------|---------------------------|
| [PB-01 Account takeover](PB-01-account-takeover.md) | someone other than the owner is using an account | impossible travel, refresh token used twice, authenticator code guessing, frozen account still being used |
| [PB-02 Leaked key or secret](PB-02-leaked-key.md) | a FortPay secret (JWT key, webhook secret, gateway key, admin session) may be known to someone else | forged payment webhooks, rejected access tokens burst, role changed |
| [PB-03 Fraud spike](PB-03-fraud-spike.md) | money is leaving in an unusual pattern (many refunds, many new recipients) | mass refund, (part 5: fraud engine alerts) |

[TABLETOP-01](TABLETOP-01-account-takeover.md) is PB-01 played for real against the local stack on 29 Dec 2026, with
the measured timeline.

## Severity and who to wake up

| Severity | Meaning | Response target |
|----------|---------|-----------------|
| SEV-1 | money is being lost now, or a key that signs tokens or webhooks is out | start within 15 minutes, any hour |
| SEV-2 | one account is compromised, or an attack is being blocked but continues | start within 1 hour |
| SEV-3 | suspicious, nothing lost (probing, one failed burst) | next working day |

FortPay is a student project with one person on call, so "who" is always the same person; the table says what a real
team would do. The tools assume an **ADMIN** account with an authenticator app (create the first one with
`scripts/grant-role.sh`).

## Evidence rules (every playbook)

- Write a short **incident log** as you go: time (IST), what you saw, what you did. The ops API writes its own audit
  rows (`ACCOUNT_FROZEN by=<you>`), but the reasons are in your head unless you write them down.
- Never paste tokens, login codes or secrets into chat tools or tickets. Refer to them by id (`jti`, `sid`, user id).
- Export the relevant Kibana search (Discover > Share > CSV) before deleting or rotating anything.
