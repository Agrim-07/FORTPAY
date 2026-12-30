# PB-01: Account takeover (ATO)

**Starts when:** an alert says someone other than the owner may be using an account: `FortPay impossible travel`,
`FortPay refresh token used twice`, `FortPay authenticator code guessing`, or a customer reports "money I didn't send".
**Severity:** SEV-2; SEV-1 if money left the account after the suspicious login.
**MITRE ATT&CK:** T1078 Valid Accounts, T1550.001 Application Access Token, T1110 Brute Force.

## 1. Detect and analyse (target: 10 minutes)

1. Open the alert email (Mailpit in the demo) and note the `user.id`, IPs, cities and times.
2. Look the account up and read its trail (newest first):
   ```
   GET /api/ops/users?email=<email>            -> id, role, frozen, authenticator on/off
   GET /api/ops/audit?userId=<id>&since=<ISO>  -> every audit row for that user
   ```
   In Kibana Discover (index `fortpay-audit-*`): `user.id:"<id>"`, last 24 hours, columns `event.action`,
   `source.ip`, `source.geo.city_name`.
3. Decide: is this the owner (VPN, travel, new phone) or someone else? Signs of someone else: a login from a new
   country followed within minutes by `TRANSFER_SENT` to a recipient never paid before; `REFRESH_REUSE_DETECTED`;
   many `MFA_FAILED` after a correct email code (the inbox is compromised, only the authenticator is holding).
4. If unsure, **contain first, ask later**: a freeze is fully reversible; money sent to a mule usually isn't.

## 2. Contain (target: 5 minutes after the decision)

1. Freeze the account. This also ends every session (all refresh-token families revoked, so every access token gets
   401 on its next request) and blocks new logins and money moves:
   ```
   POST /api/ops/users/<id>/freeze   {"reason": "INC-<n>: suspected ATO, <one line>"}
   ```
2. If the attacker sent money to another FortPay account, freeze that account too (reason: "INC-<n>: received funds
   from ATO"). Its owner may be a mule or another victim.
3. Watch for `FortPay frozen account still being used`: a `LOGIN_BLOCKED_FROZEN` means the attacker can still read
   the owner's email; a `MONEY_BLOCKED_FROZEN` means they still hold a token that hasn't been refused yet.

## 3. Eradicate

1. Contact the owner on a channel the attacker can't read (phone number on file, not the email). Tell them to change
   their **email account's** password and turn on 2-step verification there: FortPay logs in with email codes, so
   whoever reads the inbox can log in.
2. Ask them to turn on FortPay's authenticator app (TOTP) after recovery.
3. If the trail shows `MFA_FAILED` bursts, the email was already lost; the authenticator held. Record that in the
   lessons learned: it is the evidence that MFA works.

## 4. Recover

1. When the owner has secured their inbox (and only then):
   ```
   POST /api/ops/users/<id>/unfreeze
   ```
   Tell the owner their first login code may take up to 15 minutes: FortPay sends at most 3 codes per email per
   15 minutes, and the attacker's requests count (found by tabletop TT-01, ISSUE-015).
2. Money that went to a mule inside FortPay: the mule account is frozen; reverse it with a refund from the mule
   account (needs that account's owner or a ledger correction entry by an admin; FortPay has no admin refund endpoint
   yet, see "Gaps").
3. Money that left through a real gateway: open a dispute with the gateway (outside FortPay).

## 5. Learn (within 5 working days)

Write a short blameless review: timeline, what detected it, how long each step took, what slowed you down, one
improvement each for prevention, detection and response.

## Gaps found while writing this playbook

- No admin "reverse this transfer" endpoint: recovery of mule funds needs a manual ledger entry. Planned with the
  fraud engine (part 5).
- No step-up check on large transfers: an attacker with a session can send up to the per-transfer cap at once
  (ISSUE-002, part 5).
- Owner contact on a second channel needs a phone number, which FortPay doesn't store (privacy trade-off; part 8).
