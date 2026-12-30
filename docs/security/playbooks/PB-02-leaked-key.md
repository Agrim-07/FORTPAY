# PB-02: Leaked key or secret

**Starts when:** a FortPay secret may be known to someone else: found in a Git commit (Gitleaks alert in CI), in a
log, on a pastebin; or alerts suggest it: `FortPay forged payment webhooks` with signatures that *pass*; well-formed
tokens nobody issued; `FortPay role changed` that no admin confirms.
**Severity:** SEV-1 for the JWT key, webhook secrets and gateway keys; SEV-2 for an admin session.
**MITRE ATT&CK:** T1552 Unsecured Credentials, T1550.001 Application Access Token, T1098 Account Manipulation.

## The secrets and what a leak allows

| Secret (env var) | Lets the holder... | Rotate by |
|------------------|--------------------|-----------|
| `FORTPAY_JWT_KEY` | mint access tokens for ANY user, including admins | new key + restart; every session ends (tokens are signed with the old key) |
| `FORTPAY_WEBHOOK_KEY`, `RAZORPAY_WEBHOOK_SECRET`, `STRIPE_WEBHOOK_SECRET` | fake "payment captured" webhooks = free wallet money | new secret in the gateway dashboard AND in FortPay, same minute |
| `RAZORPAY_KEY_SECRET`, `STRIPE_SECRET_KEY` | create orders/refunds on FortPay's gateway account | roll the key in the gateway dashboard |
| `FORTPAY_OTP_PEPPER` | test guesses of stored login-code hashes offline (codes live 5 minutes, so low value) | new value + restart (open codes stop working) |
| `FORTPAY_TOTP_KEY` | decrypt stored authenticator secrets (with a database copy) | needs re-enrolment of every authenticator: plan it, don't rush it |
| an admin's session or inbox | freeze accounts, change roles | ops API: end that admin's sessions, freeze the admin account, demote |

## 1. Detect and analyse

1. Identify **which** secret and **since when** it was exposed (the Git commit date, the log line's time).
2. Search Kibana for misuse since then:
   - JWT key: `event.action:LOGIN_SUCCEEDED` is the only way real sessions start; a user making requests with no
     `LOGIN_SUCCEEDED` or `REFRESH_ROTATED` near them is suspicious. `TOKEN_REJECTED` bursts with
     `detail:*signature*` mean someone is trying keys.
   - Webhook secret: `event.action:TOPUP_CAPTURED` whose order id the gateway dashboard doesn't know.
   - Admin: `event.action:(ROLE_CHANGED OR ACCOUNT_FROZEN OR ACCOUNT_UNFROZEN OR SESSIONS_REVOKED)` and the `by=` in
     `fortpay.detail`.

## 2. Contain

1. **Rotate first, investigate after**: generate the new value (`openssl rand -base64 32`), set it in the secret
   store, restart. A leaked JWT key is contained only when the old key is gone from every running instance.
2. Admin session: from another admin account, `POST /api/ops/users/<admin>/sessions/revoke`, then
   `PUT /api/ops/users/<admin>/role {"role":"CUSTOMER"}` until the admin is verified.
3. Gitleaks found it in a commit: the secret is burned even after you delete the commit (clones and forks keep it).
   Rotate; then clean history only if the repository is private.

## 3. Eradicate and recover

1. Fix how it leaked (a `.env` committed, a key printed in a log, a screenshot).
2. Reverse damage: forged top-ups are ledger entries with no matching gateway payment: post correcting entries.
3. Re-enable the admin after they have secured their inbox and phone.

## 4. Learn

Add a test or scanner rule so the same leak path fails CI next time (a Gitleaks custom rule, a Semgrep rule like
part 2's `fortpay-no-secret-in-log`).
