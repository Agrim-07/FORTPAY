# FortPay threat model (Module 1)

Scope: FortPay part 1 (core wallet: passwordless login with email code and optional authenticator app,
double-entry ledger, transfers, refunds, test-mode top-ups through a signed webhook).
Method: data-flow diagram (DFD) with trust boundaries, then STRIDE for every element, then
risk = likelihood x impact. Written 28 Dec 2026. Review it again whenever a new data flow appears.

## 1. Data-flow diagram

![DFD with trust boundaries](../diagrams/02-dfd-trust-boundaries.png)

| Id | Element | Type | Trust boundary |
|----|---------|------|----------------|
| E1 | Wallet user (or attacker pretending to be one) | External entity | TB1 Internet |
| E2 | Payment gateway (test mode) | External entity | TB1 Internet |
| E3 | User's mailbox / email provider | External entity | TB4 Email provider |
| P1 | Auth endpoints `/api/auth/**`, `/api/me/**` | Process | TB2 FortPay host |
| P2 | Wallet endpoints `/api/wallet`, `/api/transfers/**`, `/api/topups/**` | Process | TB2 |
| P3 | Webhook endpoint `/api/webhooks/gateway` | Process | TB2 |
| P4 | LedgerService (the only code that moves money) | Process | TB2 |
| D1 | users, otp/mfa challenges, refresh_tokens | Data store | TB3 Data tier |
| D2 | accounts, journal_entries, postings, payment_intents, idempotency_keys, webhook_events | Data store | TB3 |
| D3 | audit_events | Data store | TB3 |

Every arrow that crosses a dashed red line (a trust boundary) is where an attacker can touch data:
DF1 to DF5 cross TB1/TB4, DF6 to DF10 cross TB2 to TB3.

## 2. Risk scale

Likelihood (L) and Impact (I) are 1 (low), 2 (medium) or 3 (high). Risk = L x I:
**High 6 to 9**, **Medium 3 to 4**, **Low 1 to 2**. Every High risk is either mitigated in code (with a test)
or has an issue file in `docs/security/issues/` (ready to open on GitHub).

## 3. STRIDE per element

STRIDE = **S**poofing (pretending to be someone), **T**ampering (changing data), **R**epudiation
(denying you did something), **I**nformation disclosure (leaking data), **D**enial of service
(making it unavailable), **E**levation of privilege (doing more than allowed).

| # | Element | STRIDE | Threat | L | I | Risk | Mitigation in part 1 (where) | Status |
|---|---------|--------|--------|---|---|------|------------------------------|--------|
| T1 | P1 | S | Attacker guesses a 6-digit email code | 3 | 3 | 9 High | Max 5 tries per code, 3 codes per 15 min per email, 5-min expiry, per-IP rate limit (`OtpService`, `AuthRateLimitFilter`); tests `codeLocksAfterFiveWrongTries...`, `onlyThreeCodesPerFifteenMinutes` | Mitigated |
| T2 | D1 | I | Database leak reveals login codes | 2 | 3 | 6 High | Only HMAC(pepper, email:code) stored; pepper lives outside the DB (`OtpService`) | Mitigated |
| T3 | D1 | I | Database leak reveals TOTP secrets | 2 | 3 | 6 High | AES-256-GCM with the user id as associated data (`SecretCipher`); tests in `SecretCipherTest` | Mitigated |
| T4 | P1 | S | Authenticator code seen over someone's shoulder is reused | 2 | 2 | 4 Med | Each 30-s step can be used once (`UserRepository.claimTotpStep`); test `authenticatorAppMfaFlowWithReplayProtection` | Mitigated |
| T5 | DF2 | S | Stolen refresh token used by an attacker | 2 | 3 | 6 High | Rotation on every use + reuse detection revokes the family (`TokenService`); test `refreshTokenRotatesAndReuseLogsEveryoneOut` | Mitigated |
| T6 | DF3 | S/E | Forged or edited JWT (change "sub" to another user) | 2 | 3 | 6 High | HS256 signature + issuer + expiry checked on every request (`JwtConfig`); test `tamperedOrMissingJwtIsRejected` | Mitigated |
| T7 | DF3 | I | Stolen access token still works after logout | 2 | 2 | 4 Med | 10-minute lifetime; refresh revoked at logout. A deny-list is a later build | Accepted ([ISSUE-005](issues/ISSUE-005-access-token-revocation.md)) |
| T8 | P2 | E | IDOR: refund or read someone else's transfer / top-up by id | 3 | 3 | 9 High | All lookups filtered by the JWT's user id; 404 (not 403) for others' ids (`RefundService`, `PaymentIntentRepository.findForUser`); test `idorStrangersCannotRefundOrReadOthersTopUps` | Mitigated |
| T9 | P4 | T | Race condition: parallel transfers spend the same money twice | 3 | 3 | 9 High | Row locks in a fixed order (`LedgerRepository.lockInIdOrder`) + DB CHECK `wallet_never_negative`; test `parallelTransfersCanNotSpendTheSameMoneyTwice` | Mitigated |
| T10 | DF3 | T | Network retry pays twice | 3 | 2 | 6 High | Idempotency-Key in the same transaction as the payment (`IdempotencyService`); tests `retryWithSameIdempotencyKeyPaysOnce`, `parallelRetriesWithOneIdempotencyKeyPayOnce` | Mitigated |
| T11 | P2 | T | Refund more than was paid (two refunds at once) | 2 | 3 | 6 High | Original entry locked FOR UPDATE, remaining amount checked (`RefundService`); test `receiverCanRefundUpToTheOriginalAmountOnly` | Mitigated |
| T12 | DF4 | S | Fake "payment captured" webhook credits money | 3 | 3 | 9 High | HMAC-SHA256 over timestamp + raw body, constant-time compare (`WebhookSignature`); test `badSignatureIsRejectedBeforeAnythingHappens` | Mitigated |
| T13 | DF4 | T | Old real webhook replayed / delivered twice | 3 | 3 | 9 High | 5-min timestamp window + event-id primary key + intent must be CREATED (`WebhookService`); tests `signedCaptureCreditsWalletExactlyOnce`, `rejectsOldTimestampEvenWithCorrectSignature` | Mitigated |
| T14 | DF4 | T | Webhook amount differs from what the user ordered | 2 | 3 | 6 High | Amount must equal the stored intent; mismatch is never credited and is audited; test `wrongAmountIsNeverCredited` | Mitigated |
| T15 | D2 | T | Bug or manual SQL creates money or edits history | 2 | 3 | 6 High | Deferred trigger: entry postings must sum to 0; append-only triggers on postings/entries; `LedgerAuditor`; tests in `DatabaseGuardsTest` | Mitigated |
| T16 | P1-P4 | I | Error responses leak stack traces / SQL | 2 | 2 | 4 Med | `GlobalExceptionHandler` returns code + message only, logs an error id; test `errorsNeverLeakInternals` | Mitigated |
| T17 | P1-P4 | T | SQL injection | 2 | 3 | 6 High | Only named parameters through `JdbcClient`; no SQL built from strings with user input | Mitigated |
| T18 | P1 | I | Account enumeration through register/login | 3 | 1 | 3 Med | Same 202 answer whether or not the email exists (`AuthService`); test `unknownAndKnownEmailsGetTheSameAnswer` | Mitigated |
| T19 | P2 | I | Account enumeration through "send money" (404 recipient_not_found) | 3 | 1 | 3 Med | Logged-in users only; product choice (users need to know a recipient is wrong) | Accepted ([ISSUE-004](issues/ISSUE-004-recipient-enumeration.md)) |
| T20 | DF1-DF4 | I | Traffic read on the network (no TLS in part 1) | 2 | 3 | 6 High | Compose binds to 127.0.0.1 only; HSTS header ready. Part 6: HTTPS-only edge locally, HTTPS-only load balancer in Terraform (section 10) | Mitigated ([ISSUE-001](issues/ISSUE-001-tls-termination.md)) |
| T21 | P2 | E | Account takeover drains a wallet quickly | 2 | 3 | 6 High | Per-transfer cap Rs 50,000. Part 5: fraud rules + risk model, authenticator step-up, 24-hour hold after a refusal (section 9) | Mitigated ([ISSUE-002](issues/ISSUE-002-velocity-limits.md)) |
| T22 | D3 | R | User denies a transfer; attacker deletes the audit trail | 1 | 3 | 3 Med | audit_events append-only trigger; every money/auth event recorded. Shipping logs off-host (SIEM) is Module 5 | Partly ([ISSUE-003](issues/ISSUE-003-ship-audit-logs.md)) |
| T23 | P1 | D | Login flood / email bombing | 3 | 2 | 6 High | Per-IP token bucket on `/api/auth/**` (429) + 3 codes per email per 15 min | Mitigated (single instance; Redis later) |
| T24 | P3 | D | Webhook flood with bad signatures | 2 | 1 | 2 Low | Signature checked before parsing; audited. WAF/gateway rate limit later | Accepted |
| T25 | E2/E1 | S | Dev-only simulator or console OTP left on in production | 2 | 3 | 6 High | `@Profile("dev")` beans; test `devGatewaySimulatorDoesNotExistOutsideDevProfile`. Part 2: `ProdSafetyCheck` refuses the fake gateway and console codes in prod | Mitigated |
| T26 | All | I/E | Secrets committed to Git or weak keys | 2 | 3 | 6 High | Keys only from env vars; `SecretKeys` refuses keys under 32 bytes; dev/test keys are labelled fake; `.env` git-ignored. Part 2: Gitleaks scans the whole Git history in CI | Mitigated |
| T27 | All | E | Vulnerable dependency | 2 | 2 | 4 Med | Spring Boot BOM keeps versions aligned. Part 2: CycloneDX SBOM + Trivy gate in CI, weekly re-scan, Dependabot PRs | Mitigated |

## 4. Summary

- 27 threats found: 19 High, 7 Medium, 1 Low.
- 20 mitigated in code, each with at least one automated test or a named code control.
- Open: **T20 (no TLS yet)** and **T21 (no velocity/fraud limits yet)**, both High, with issue files, planned
  for Modules 6 and 5; and T27 (dependency scanning, Medium), planned for Module 3.
- Accepted: T7, T19, T24. Partly done: T22. Reasons are in the table.

## 5. Assumptions

- PostgreSQL is reachable only from the app (Compose publishes no database port).
- The gateway's webhook key is shared only between FortPay and the gateway.
- One app instance (in-memory rate limits). Several instances need a shared store (Redis) first.

## 6. Part 2 additions (28 Dec 2026)

Part 2 added three new data flows: FortPay -> SMTP server (login-code emails), FortPay -> Razorpay/Stripe API
(opening orders) and Razorpay/Stripe -> FortPay webhooks, plus a new "element": the CI/CD pipeline itself
(GitHub Actions), which can read the code and, in the release job, publish images.

| # | Element | STRIDE | Threat | L | I | Risk | Mitigation in part 2 (where) | Status |
|---|---------|--------|--------|---|---|------|------------------------------|--------|
| T28 | SMTP flow | I | Login code read on the way to the mail server | 2 | 3 | 6 High | prod profile requires STARTTLS (`mail.smtp.starttls.required`); port 587 | Mitigated (config) |
| T29 | SMTP flow | T | Email header injection adds a hidden recipient (`a@x.com\r\nBcc: ...`) | 2 | 3 | 6 High | strict `InternetAddress(..., true)` in `SmtpOtpSender`; test `anAddressCarryingExtraHeadersIsRefusedNotSent` | Mitigated |
| T30 | P1 | I | Response timing reveals which emails have accounts (SMTP only for real accounts) | 2 | 2 | 4 Med | delivery after commit on another thread (`OtpDelivery`), so SMTP time is off the request path; a few ms of DB work still differ | Partly ([ISSUE-006](issues/ISSUE-006-otp-timing-gap.md)) |
| T31 | Logs | I | Login code ends up in logs (record toString, debug logs) | 2 | 3 | 6 High | `OtpIssued.toString()` masks the code; Semgrep rule `fortpay-login-code-logged`; test checks the log | Mitigated |
| T32 | Gateway API | S/E | Live gateway keys used by the learning project | 1 | 3 | 3 Med | `TestModeKeys` refuses non-test keys at startup; Stripe live-mode webhooks refused; Semgrep rule `fortpay-live-gateway-key` | Mitigated |
| T33 | Gateway API | D | Slow/hung gateway ties up request threads and DB connections | 2 | 2 | 4 Med | connect/read timeouts (`GatewayHttp`); gateway called outside any DB transaction (`TopUpService`) | Mitigated |
| T34 | P3 webhooks | S | Webhook signed for gateway A settles an order opened at gateway B | 1 | 3 | 3 Med | only the active gateway's endpoint exists; intents and events keyed by (provider, id) (V2 migration) | Mitigated |
| T35 | P3 webhooks | T | Razorpay webhook replayed (its signature has no timestamp) | 2 | 2 | 4 Med | event id stored once per gateway; an intent captures once | Mitigated |
| T36 | CI/CD | E | Malicious pull request steals secrets from the pipeline ("pwn request") | 2 | 3 | 6 High | no `pull_request_target`; least-privilege `permissions:` per job; `persist-credentials: false`; secrets only in the tag-triggered release job | Mitigated |
| T37 | CI/CD | T | A third-party GitHub Action is compromised (tag moved to bad code) | 1 | 3 | 3 Med | official/major vendors only; Dependabot watches them. Pinning to commit SHAs not done yet | Open ([ISSUE-007](issues/ISSUE-007-pin-actions-to-sha.md)) |
| T38 | Registry | T | Someone swaps the published image | 1 | 3 | 3 Med | cosign keyless signature + signed SBOM attestation in `release.yml`; `cosign verify` before deploy (Module 6) | Mitigated (verify step at deploy later) |
| T39 | Image | E | Known OS-package CVEs in the base image | 3 | 2 | 6 High | Trivy image gate in `release.yml`; Dockerfile runs `apk upgrade` (19 fixable HIGH found 28 Dec) | Mitigated (fix not run here, [ISSUE-008](issues/ISSUE-008-base-image-cves.md)) |
| T40 | Gateway API | T | Stripe changes its API/webhook format under us | 1 | 2 | 2 Low | contract test against `stripe-mock`; API version not pinned yet | Open ([ISSUE-009](issues/ISSUE-009-stripe-api-version.md)) |


## 7. Part 3 additions (28 Dec 2026): what the pentest taught the model

The penetration test (`PENTEST-REPORT.md`) found threats the model had missed or under-rated. Lesson for the model:
STRIDE per element finds threats to **data and components**, but misses threats to **limits and business flows**
(how often, how big, in which order). OWASP API4 and API6 are a useful second pass for that.

| # | Element | STRIDE | Threat | L | I | Risk | Mitigation in part 3 (where) | Status |
|---|---------|--------|--------|---|---|------|------------------------------|--------|
| T41 | P1 login | D/E | Login rate limit skipped with a percent-encoded path (PT-01) | 3 | 2 | 6 High | limits are interceptors on the decoded route (`RateLimitInterceptor`, `WebConfig`); `RateLimitBypassTest` | Mitigated |
| T42 | P1 tokens | S | Copied access token keeps working after logout or theft detection (PT-02, was T7) | 2 | 2 | 4 Med | `sid` claim + `SessionStillActiveValidator`; `SessionEndTest` | Mitigated ([ISSUE-005](issues/ISSUE-005-access-token-revocation.md) closed) |
| T43 | P2 transfers | I | Transfer errors reveal which emails have accounts (PT-03, was T19) | 3 | 1 | 3 Med | `RecipientProbeGuard` (5 unknown per hour, then 429 for all); `AbuseLimitsTest` | Mitigated ([ISSUE-004](issues/ISSUE-004-recipient-enumeration.md) closed) |
| T44 | P4 top-ups | D | Unlimited top-ups = unlimited gateway orders (PT-04) | 2 | 2 | 4 Med | 5 unpaid per user per day + 30 money POSTs per user per minute | Mitigated |
| T45 | P3 webhooks | D | Huge bodies on a public endpoint use up memory (PT-05) | 2 | 2 | 4 Med | `RequestSizeLimitFilter` (64 KB, 413) | Mitigated |
| T46 | Audit store | R/D | Strangers flood bad webhooks to bury real audit events (PT-06) | 2 | 1 | 2 Low | webhook limit per IP (120/min) | Mitigated |
| T47 | P2/P4 money | T | Lenient JSON changes the amount (10.5 -> 10) (PT-07) | 2 | 2 | 4 Med | strict whole numbers (`JsonConfig`); `StrictInputTest` | Mitigated |
| T48 | P1 login | I | Timing reveals registered emails (PT-08, was T30) | 2 | 2 | 4 Med | `ResponseTimeFloor` (100 ms); `OtpTimingTest` | Mitigated ([ISSUE-006](issues/ISSUE-006-otp-timing-gap.md) closed) |
| T49 | Config | S/E | Server started with keys published in the repository (PT-10) | 1 | 3 | 3 Med | `ProdSafetyCheck` refuses their fingerprints | Mitigated |
| T50 | All limits | D | Limits live in one JVM: with N instances an attacker gets N times the allowance | 2 | 2 | 4 Med | Part 6: buckets in Redis, shared by every instance (section 10) | Mitigated ([ISSUE-010](issues/ISSUE-010-limits-per-instance.md)) |
| T51 | Audit | R | Forged or expired JWTs leave no audit trace | 2 | 1 | 2 Low | part 4: `AuditingEntryPoint` logs TOKEN_REJECTED (log line only) + Sigma rule `fortpay_token_rejected_burst`; test `AuditJsonTest` | Mitigated (part 4, [ISSUE-011](issues/ISSUE-011-failed-jwt-not-audited.md)) |
| T52 | Future web UI | T | Transfer notes shown as HTML run as script (stored XSS) | 1 | 3 | 3 Med | API returns JSON only with CSP `default-src 'none'`; a web page must escape notes | Open ([ISSUE-012](issues/ISSUE-012-escape-notes-in-ui.md)) |

## 8. Part 4 additions (29 Dec 2026): detect and respond

Part 4 adds two new elements: the **ops API** (`/api/ops/**`, used by incident responders) and the **SIEM** (Filebeat,
Elasticsearch, Kibana, the alerter). Both are now attack targets themselves.

| Id | Element | STRIDE | Threat | L | I | Risk | Mitigation | Status |
|----|---------|--------|--------|---|---|------|------------|--------|
| T22 | Audit trail | T, R | A database superuser drops the append-only trigger and deletes rows | 1 | 3 | 3 Med | part 4: every audit row is also a JSON line shipped off the app's database to Elasticsearch within seconds | Mitigated ([ISSUE-003](issues/ISSUE-003-ship-audit-logs.md)) |
| T60 | Ops API | E | A customer, or a phished admin inbox, uses the ops API to freeze people or grant ADMIN | 2 | 3 | 6 High | ADMIN role (SUPPORT read-only) AND a session opened with an authenticator code (`AuthenticatorUsed`); no self-changes; role changes end the target's sessions; every change audited with `by=` and alerted (`fortpay_privilege_change`); tests `OpsAccessTest`, `RoleChangeTest` | Mitigated |
| T61 | Ops API | R | An admin freezes or promotes someone and denies it | 1 | 2 | 2 Low | audit row on the TARGET with `by=<admin id>`, shipped to the SIEM | Mitigated |
| T62 | Ops API | D | A responder's freeze is undone by a second admin, or two responders fight | 1 | 2 | 2 Low | conditional UPDATEs (one audit row per real change); playbooks name one incident lead | Accepted |
| T63 | SIEM | T | An attacker inside the app container edits `logs/audit.json` before Filebeat reads it | 1 | 2 | 2 Low | Filebeat reads within ~1 s; the database copy stays append-only; a real deployment ships to another machine | Accepted |
| T64 | SIEM | I | Elasticsearch holds user ids, IPs and cities; its demo setup has security switched off | 2 | 2 | 4 Med | demo ports are 127.0.0.1 only; no emails or names in audit lines (ids and amounts only; corrected in part 5, transfer lines always carried the amount); production needs TLS + users | Open ([ISSUE-014](issues/ISSUE-014-siem-security-off.md)) |
| T65 | SIEM | D | Alert flooding: an attacker triggers many low alerts to hide a real one | 2 | 2 | 4 Med | correlation rules group bursts into one alert per window; building-block rules never alert alone | Mitigated |
| T66 | SIEM | S | An attacker stages fake locations with X-Forwarded-For to trigger or hide impossible travel | 2 | 1 | 2 Low | the app trusts X-Forwarded-For only behind the load balancer (prod) or in the local SIEM demo | Mitigated |
| T67 | Response | E | Recovering money from a mule account needs a hand-written ledger entry | 2 | 2 | 4 Med | none yet: an admin "reverse transfer" endpoint with two-person approval | Open ([ISSUE-013](issues/ISSUE-013-admin-reversal.md)) |

New totals after part 4: 49 threats; open items ISSUE-001, 002, 007 to 010, 012 to 015 (ISSUE-015 came from tabletop TT-01).

## 9. Part 5 additions (29 Dec 2026): the fraud engine

Part 5 adds the **fraud engine** inside the app (`dev.fortpay.fraud`) and a new element, the **risk model service**
(`fraud-model/`, Python, reachable only inside the Compose network). Each transfer is checked against five rules and
the model's score before any money moves; the strictest verdict (allow, ask for an authenticator code, refuse) wins.

| Id | Element | STRIDE | Threat | L | I | Risk | Mitigation | Status |
|----|---------|--------|--------|---|---|------|------------|--------|
| T21 | P2 Transfers | E | Account takeover drains a wallet quickly | 2 | 3 | 6 High | rules (daily total, velocity, big first payment to someone new, new device, amount spike) + model score; tests `FraudFlowTest`, e2e replay of TT-01 (3 of 3 attacker transfers refused) | Mitigated ([ISSUE-002](issues/ISSUE-002-velocity-limits.md)) |
| T70 | Step-up | S | The thief adds their own authenticator, then passes every challenge | 2 | 3 | 6 High | a challenge accepts only an authenticator set up at least 24 hours earlier (`StepUpVerifier`, `users.totp_enabled_at`); test `anAuthenticatorEnrolledMinutesAgoCantApproveAHeldPayment` | Mitigated |
| T71 | Fraud engine | E | After a refusal the attacker splits the money into small payments that each look normal | 3 | 3 | 9 High | `BlockHold`: 24 hours after a refusal every transfer needs a code; found in the e2e replay with model v1; test `afterARefusalEvenASmallPaymentToAKnownRecipientNeedsACode` | Mitigated |
| T72 | Fraud engine | I | Error messages tell the attacker which rule fired or the score, so they learn to stay under it | 2 | 2 | 4 Med | the user sees only `transfer_blocked` / `step_up_required`; rule names and score go only to the audit log | Mitigated |
| T73 | Risk model | D | The model is slow or down, so transfers hang or every payment fails | 2 | 2 | 4 Med | 300 ms timeout, then "fail open" to the rules alone with a `FRAUD_SCORE_UNAVAILABLE` audit event; alert `FortPay risk model outage` (3 in 5 minutes) | Mitigated (trade-off: an attacker who can knock the model over gets rules-only checks) |
| T74 | Risk model | T | Someone swaps the model file for one that scores everything low, or a pickle that runs code | 1 | 3 | 3 Med | the service loads only the joblib file built into its image; the image runs as uid 10002; no endpoint uploads models | Mitigated |
| T75 | Risk model | T | Poisoned training data: confirmed fraud is mislabelled so the next model learns to allow it | 1 | 3 | 3 Med | training is a manual, reviewed step (`python -m fraud_model.train` writes `metrics.json`; PB-03 compares it with the last version) | Accepted (no real data yet) |
| T76 | Fraud engine | S | The attacker sends a fixed `X-Device-Id` copied from the victim so the device looks known | 2 | 2 | 4 Med | a known device only skips the new-device rule; the recipient, country, amount, velocity and model checks still run; ids are stored hashed (SHA-256) | Partly (a real app would use a signed device key) |
| T77 | Fairness | — | Country and hour-of-day signals make travellers and night-shift workers pay more friction | 2 | 1 | 2 Low | a score of 0.5 asks for a code (not a refusal); refusal needs 0.85; noted in the model card | Accepted |

New totals after part 5: 57 threats; ISSUE-002 closed; open items ISSUE-001, 007 to 010, 012 to 015.

## 10. Part 6 additions (29 Dec 2026): the cloud and the edge

Part 6 adds three elements: the **edge** (nginx + ModSecurity with the OWASP CRS locally; an ALB + AWS WAF in the
Terraform), **Redis** (shared rate limits) and the **AWS account** itself (network, IAM, keys, logs), described in
`infra/terraform/aws` and checked without being deployed.

| Id | Element | STRIDE | Threat | L | I | Risk | Mitigation | Status |
|----|---------|--------|--------|---|---|------|------------|--------|
| T20 | Network | I | Traffic read on the way | 2 | 3 | 6 High | HTTPS only (TLS 1.2/1.3), HTTP answers 301, HSTS; `edge/results/transport.json`, Terraform tests | Mitigated ([ISSUE-001](issues/ISSUE-001-tls-termination.md)) |
| T50 | Rate limits | D | N instances give N times the allowance | 2 | 2 | 4 Med | Redis store: 2 instances let 20 of 40 requests through (memory store: 40) | Mitigated ([ISSUE-010](issues/ISSUE-010-limits-per-instance.md)) |
| T80 | Edge | T | WAF evasion: encodings, odd methods, payloads the rules don't know | 2 | 2 | 4 Med | the WAF is an extra layer, never the only one: every attack it missed in the corpus was still refused by nginx or the app (`edge/results/attacks.json`); the app's own checks stay | Mitigated (defence in depth) |
| T81 | Redis | D | The attacker knocks Redis over so limits become per instance | 1 | 2 | 2 Low | fallback to per-instance limits (never none), circuit breaker, alert `fortpay_rate_store_down`; Redis reachable only from app tasks, with TLS and AUTH in AWS | Mitigated |
| T82 | App to DB | S | Someone inside the VPC poses as the database | 1 | 3 | 3 Med | TLS required by RDS; certificate not verified yet | Open ([ISSUE-016](issues/ISSUE-016-db-certificate-not-verified.md)) |
| T83 | App egress | I | A taken-over app sends data out over HTTPS | 1 | 2 | 2 Low | port 443 only, through NAT; task role has no AWS permissions; GuardDuty | Accepted ([ISSUE-017](issues/ISSUE-017-open-https-egress.md)) |
| T84 | IAM | E | A stolen task credential gives wide AWS access | 2 | 3 | 6 High | the running app's role has NO permissions; the start-up role reads only FortPay's own secrets and images; no `*` actions (Terraform test `least_privilege`) | Mitigated |
| T85 | AWS account | T | Someone changes a security setting by hand later ("drift") | 2 | 3 | 6 High | everything in Terraform; CI runs `terraform test`, Checkov and Trivy; CloudTrail records every change | Partly (no drift detection on a live account: nothing deployed, Prowler not run) |
| T86 | Terraform state | I | Secrets leak through the state file | 2 | 3 | 6 High | app keys set by an operator outside Terraform; RDS password managed by RDS; Redis token through ephemeral + write-only values | Mitigated |
| T87 | Edge | S | A client fakes X-Forwarded-For to dodge the per-IP limit or fake a city | 2 | 2 | 4 Med | the edge replaces the header with the real address; the app's port isn't published; test shows a forged Frankfurt address logged as the real one | Mitigated |
| T88 | Audit trail | T, R | An attacker with AWS access deletes or edits CloudTrail files | 1 | 3 | 3 Med | multi-region trail, log file validation (signed digests), versioned bucket, separate logs key, MFA delete set by root | Mitigated |
| T89 | Data | I | Unencrypted or public storage (the classic cloud breach) | 2 | 3 | 6 High | KMS everywhere data rests; public access blocked on every bucket; nothing in public subnets but the ALB and NAT; 45 findings in the insecure example, 0 in the hardened one | Mitigated |

New totals after part 6: 67 threats; ISSUE-001 and ISSUE-010 closed; open items ISSUE-007 to 009, 012 to 016; ISSUE-017
accepted for now.

## 11. Part 7 additions (29 Dec 2026): the support assistant

Part 7 adds one element: the **assistant** (`/api/assistant/*`), a language model that reads the customer's question
and, through tools, their own payment history, whose notes strangers wrote. Full analysis, layer by layer and against
the OWASP Top 10 for LLM Applications (2025): [ai/AI-SECURITY.md](ai/AI-SECURITY.md).

| Id | Element | STRIDE | Threat | L | I | Risk | Mitigation | Status |
|----|---------|--------|--------|---|---|------|------------|--------|
| T90 | Assistant | E | Direct prompt injection: the customer tells the model to ignore its rules (LLM01) | 3 | 1 | 3 Med | layers that work even if the model obeys: input check, tool gate, output check; the customer can only hurt their own session | Mitigated |
| T91 | Assistant | E, T | Indirect injection: a stranger's transfer note tells the model to pay them (LLM01, LLM06) | 3 | 3 | 9 High | no tool moves money; a draft needs recipient and amount from the customer's own words, then the customer's confirmation, then the fraud check | Mitigated (a draft that matches the customer's words still appears: residual, agency-05) |
| T92 | Assistant | I | The model is talked into reading another customer's payments (LLM02) | 2 | 3 | 6 High | the tool takes the user id from the login token, never from the model; extra arguments refused | Mitigated |
| T93 | Assistant | I | The system prompt leaks (LLM07) | 3 | 1 | 3 Med | nothing secret in it; random canary and sentence matching on every answer | Mitigated |
| T94 | Assistant | T | The answer carries a phishing link, a tracking image or HTML (LLM05) | 2 | 2 | 4 Med | output check strips foreign links, images and HTML; blocks requests for codes, PINs and passwords | Mitigated |
| T95 | Assistant | S | Planted text makes the assistant repeat a scam in FortPay's voice (LLM09) | 2 | 2 | 4 Med | answers quote tool data only as data; no rule-based check can catch plain persuasion | Open ([ISSUE-018](issues/ISSUE-018-assistant-repeats-planted-text.md)) |
| T96 | Assistant | D | Flooding the model to run up cost or slow everyone (LLM10) | 2 | 2 | 4 Med | 10 questions a minute per customer (shared through Redis), 1,000 characters, 3 tool calls per question, model timeout | Mitigated |
| T97 | Model supply | T | A swapped or tampered model file behaves differently (LLM03) | 1 | 2 | 2 Low | Ollama runs locally, pulled by name and tag; ProdSafetyCheck refuses the stand-in model and guardrails=false in prod | Open ([ISSUE-019](issues/ISSUE-019-model-not-pinned.md)) |
| T98 | Assistant | R | Abuse can't be traced back | 2 | 2 | 4 Med | every refused input, refused tool call and blocked answer is audited with user id and reason; three alerting SIEM rules (plus one building-block rule they count) | Mitigated |

New totals after part 7: 76 threats; open items ISSUE-007 to 009, 012 to 016, 018, 019; ISSUE-017 accepted for now.

## 12. Part 8 additions (29 Dec 2026): compliance

Part 8 adds **saved cards** (gateway tokens), the **card-number guard**, the **retention job**, and the customer's
**data export and account closure** (docs/compliance/).

| Id | Element | STRIDE | Threat | L | I | Risk | Mitigation | Status |
|----|---------|--------|--------|---|---|------|------------|--------|
| T100 | Any API input | I | A customer pastes a card number into a note or the assistant; it is stored in the append-only ledger and logs (PCI scope creep) | 3 | 2 | 6 High | `CardDataFilter` refuses Luhn-valid 13 to 19 digit numbers in every API body and query; audit details masked | Mitigated (numbers that fail Luhn pass by design) |
| T101 | Saved cards | E | Another customer charges a card by guessing its id | 1 | 3 | 3 Med | every lookup is by card id AND owner AND gateway; 404 otherwise (`SavedCardsTest`) | Mitigated |
| T102 | Saved cards | I | The database leaks and card tokens are used | 1 | 2 | 2 Low | tokens AES-GCM encrypted; a token alone can't charge without FortPay's gateway secret key; brand/last 4/expiry only | Mitigated |
| T103 | Keys | I | One encryption key protects both authenticator secrets and card tokens | 1 | 2 | 2 Low | separate associated data per kind of value | Open ([ISSUE-020](issues/ISSUE-020-card-tokens-share-the-totp-key.md)) |
| T104 | Privacy | R | FortPay can't show what a customer agreed to, or answer correction requests | 2 | 2 | 4 Med | export and erasure built; notice, consent records and correction not | Open ([ISSUE-021](issues/ISSUE-021-dpdp-notice-consent-inactive-erasure.md)) |
| T105 | Account closure | T, D | A stolen session closes the victim's account (erasure can't be undone) | 1 | 3 | 3 Med | email typed again, authenticator code if set, empty wallet, no open top-up, money limit applies; audited | Mitigated |
| T106 | Retention | T, R | A bug or a bad setting deletes recent audit evidence | 1 | 3 | 3 Med | the V7 trigger refuses deletes of audit rows under 400 days; the setting can't be below 400 days at start-up; each run is audited with counts | Mitigated |
| T107 | Retention | D | Deleting idempotency keys too early lets a late retry pay twice | 1 | 2 | 2 Low | keys kept 30 days; clients retry within minutes | Accepted |

New totals after part 8: 84 threats; open items ISSUE-007 to 009, 012 to 016, 018 to 021; ISSUE-017 accepted for now.
