# FortPay: a security-first payments wallet

FortPay is a small PayPal-style wallet built the way a payments security team would build it: passwordless login, a
double-entry ledger, test-mode payment gateways, fraud screening, attack detection and a hardened edge, with every
control backed by a test. It runs on your own machine and never handles real money.

![Architecture](docs/diagrams/01-architecture.png)

## Features

- **Passwordless login:** email one-time codes, optional authenticator app (TOTP), short-lived JWTs and rotating
  refresh tokens with theft detection.
- **Double-entry ledger:** every rupee moves as a balanced entry; PostgreSQL itself refuses unbalanced entries,
  negative wallets and edits to history.
- **Transfers and refunds** that are safe against double spending and network retries (row locks and idempotency keys).
- **Test-mode Razorpay and Stripe:** the wallet is credited only by a signed, fresh, first-time webhook with the right
  amount. Live keys are refused.
- **Fraud engine:** five rules plus a scikit-learn risk model served by FastAPI. The strictest answer wins: allow, ask
  for an authenticator code, or refuse ([fraud-model/README.md](fraud-model/README.md)).
- **Attack detection:** JSON audit logs go to Elasticsearch and Kibana, Sigma rules mapped to MITRE ATT&CK raise email
  alerts, and an ops API can freeze an account ([siem/README.md](siem/README.md)).
- **Edge:** nginx, ModSecurity and the OWASP Core Rule Set over HTTPS, with rate limits shared through Redis
  ([edge/README.md](edge/README.md)).
- **AWS as code:** a hardened Terraform setup next to a deliberately insecure one for comparison. It was never deployed
  ([infra/README.md](infra/README.md)).
- **Support assistant that can't move money:** it only prepares drafts the customer confirms, behind input, tool and
  output checks ([docs/security/ai/AI-SECURITY.md](docs/security/ai/AI-SECURITY.md)).
- **Privacy:** card numbers are refused at the door, saved cards are gateway tokens, old data is deleted daily, and
  customers can export their data or close their account ([docs/compliance/](docs/compliance/README.md)).

"Part 1" to "Part 8" in code comments, diagrams and documents are the development phases, in order: core wallet, security
pipeline and gateways, penetration test, detection, fraud engine, cloud security, assistant, compliance.

## Security work

- [Threat model](docs/security/THREAT-MODEL.md) (STRIDE) and [secure build](docs/security/SECURE-BUILD.md): each control
  mapped to code and a test.
- [Penetration test report](docs/security/PENTEST-REPORT.md): OWASP Top 10 and API Security Top 10.
- [Pipeline](docs/security/DEVSECOPS-PIPELINE.md): Semgrep, Gitleaks, Trivy, Checkov, OWASP ZAP, signed releases.
- [Incident playbooks](docs/security/playbooks/) and [known open issues](docs/security/issues/).

## Tech stack

| Area | Used |
|------|------|
| Backend | Java 21, Spring Boot 4.2, Spring Security, Flyway, PostgreSQL 16, Redis, Bucket4j |
| Fraud model | Python, scikit-learn, FastAPI |
| Detection | Elasticsearch, Kibana, Filebeat, Sigma, pySigma |
| Edge and cloud | Docker Compose, nginx, ModSecurity, OWASP CRS, Terraform (AWS) |
| Tests and quality | JUnit 5, Testcontainers, GreenMail, stripe-mock, pytest, Checkstyle, PMD, SpotBugs |
| Pipeline | GitHub Actions, Semgrep, Gitleaks, Trivy, Checkov, actionlint, OWASP ZAP, Syft, cosign |

## Run it

You need Docker Desktop. Then:

```bash
cp .env.example .env            # Windows: copy .env.example .env
docker compose up --build
```

The API is on http://localhost:8080 and the Mailpit inbox (login-code emails) on http://localhost:8025, both only
reachable from your own machine. Walk through every feature with `docs/api-requests.http` (IntelliJ or VS Code
REST Client).

If the image build can't download Maven dependencies inside Docker on your network, build the jar outside Docker:
`mvn -DskipTests package`, then `docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml up --build`.

Without Docker for the app (Java 21 + a local PostgreSQL):

```bash
SPRING_PROFILES_ACTIVE=dev DB_URL=jdbc:postgresql://localhost:5432/fortpay DB_USER=fortpay DB_PASSWORD=... mvn spring-boot:run
```

## Test and check the code

```bash
mvn verify      # compiles, runs all 209 Java tests (Docker must be running: Testcontainers starts PostgreSQL),
                # then Checkstyle, PMD, CPD and SpotBugs; fails on any finding
mvn test        # tests only
```

## Profiles

| Profile | Use | Notes |
|---------|-----|-------|
| `dev` | your laptop / Docker Compose | fake public keys, login codes in the log, fake gateway endpoint `/api/dev/gateway/capture/{id}` |
| `test` | automated tests | fake keys, Testcontainers PostgreSQL |
| `prod` | a real server | all four `FORTPAY_*` keys required (`openssl rand -base64 32`); SMTP delivery with STARTTLS; gateway must be razorpay or stripe with TEST keys (`ProdSafetyCheck`) |

## API

| Method and path | Auth | What it does |
|-----------------|------|--------------|
| `POST /api/auth/register` | none | create account + send code (same answer whether or not the email exists) |
| `POST /api/auth/otp/request` | none | send a new login code |
| `POST /api/auth/otp/verify` | none | code -> tokens, or `mfaRequired` + `mfaToken` |
| `POST /api/auth/mfa/verify` | none | mfaToken + authenticator code -> tokens |
| `POST /api/auth/token/refresh` | none | rotate refresh token -> new pair |
| `POST /api/auth/logout` | none | revoke the refresh-token family |
| `GET /api/me` | Bearer | your profile |
| `POST /api/me/totp/setup`, `POST /api/me/totp/enable` | Bearer | turn on authenticator-app MFA |
| `GET /api/wallet` | Bearer | balance + recent activity |
| `POST /api/transfers` | Bearer + Idempotency-Key (+ `X-Device-Id`, `X-Step-Up-Code`) | send money by email; may answer 403 `step_up_required`, `step_up_failed`, `authenticator_required` or `transfer_blocked` |
| `POST /api/transfers/{id}/refunds` | Bearer + Idempotency-Key | refund (part of) a transfer you received |
| `POST /api/topups`, `GET /api/topups/{id}` | Bearer (+ key for POST) | start / check adding money (opens a gateway order; 502 if the gateway is down); optional `cardId` pays with a saved card |
| `POST /api/webhooks/{gateway\|razorpay\|stripe}` | that gateway's signature | the ACTIVE gateway tells us a payment succeeded/failed (other paths: 404) |
| `GET /api/ops/users?email=` | Bearer, SUPPORT/ADMIN + authenticator | look an account up (id, role, frozen) |
| `GET /api/ops/audit?userId=&since=&limit=` | Bearer, SUPPORT/ADMIN + authenticator | the audit trail, newest first |
| `POST /api/ops/users/{id}/freeze`, `/unfreeze` | Bearer, ADMIN + authenticator | hold an account (ends sessions, blocks login and money) |
| `POST /api/ops/users/{id}/sessions/revoke` | Bearer, ADMIN + authenticator | log a user out everywhere |
| `PUT /api/ops/users/{id}/role` | Bearer, ADMIN + authenticator | CUSTOMER, SUPPORT or ADMIN (alerted) |
| `POST /api/cards`, `GET /api/cards`, `DELETE /api/cards/{id}` | Bearer | save a gateway card token (`pm_...`), list (brand, last 4, expiry), remove |
| `GET /api/me/export` | Bearer | everything FortPay holds about you, as JSON |
| `POST /api/me/close` | Bearer (+ `X-Step-Up-Code` if you use an authenticator) | close the account; needs your email typed again and an empty wallet |
| `POST /api/assistant/chat` | Bearer | ask the assistant about your own payments; answer + any drafts it prepared |
| `GET /api/assistant/drafts` | Bearer | your pending payment drafts |
| `POST /api/assistant/drafts/{id}/confirm` | Bearer (+ `X-Device-Id`, `X-Step-Up-Code`; the draft id is the idempotency key) | send a draft (a normal transfer, same answers as `POST /api/transfers`) |
| `POST /api/assistant/drafts/{id}/cancel` | Bearer | drop a draft |
| `GET /actuator/health` | none | health check |

Limits (all in `application.yml` under `fortpay.limits`): login 20/min per IP, webhooks 120/min per IP, money
POSTs 30/min per user, 5 unpaid top-ups per user per day, 5 unknown recipients per user per hour, bodies up to 64 KB.
Over a limit: `429` with `Retry-After`; too big: `413`. "Send code" and "register" always take at least 100 ms.

## SIEM

```bash
docker compose -f docker-compose.yml -f docker-compose.siem.yml up -d --build --wait   # needs ~3 GB free RAM
```

Kibana http://localhost:5601, alert emails http://localhost:8025. Make yourself an admin (after registering and turning
on the authenticator app): `./scripts/grant-role.sh you@example.com ADMIN`, then log in again. Stage attacks:
`python siem/simulate.py`. Details: [siem/README.md](siem/README.md).

## Edge and shared limits

```bash
./scripts/make-dev-cert.sh                       # once: a self-signed certificate for localhost
docker compose -f docker-compose.yml -f docker-compose.edge.yml up -d --build --wait --scale app=2
curl --cacert edge/certs/server.crt https://localhost:8443/actuator/health
```

The API is now on https://localhost:8443 only (http://localhost:8080 answers with a redirect). Details and results:
[edge/README.md](edge/README.md). The AWS version: [infra/README.md](infra/README.md).

## Fraud engine

`docker compose up --build` also starts the risk model (`fraud-model`). Limits are under `fortpay.fraud` in
`application.yml` (`FORTPAY_FRAUD_ENABLED=false` turns the engine off). Retrain the model:
`cd fraud-model && pip install -r requirements-dev.txt && python -m fraud_model.train` (writes `model/metrics.json`;
read `model/MODEL-CARD.md` first: the training data is synthetic). Replay the takeover: `python fraud-model/e2e.py --mode replay`.

## Security pipeline

| Command | Does |
|---------|------|
| `./scripts/security-scan.sh` | Semgrep, Gitleaks, Trivy (SBOM + config), Checkov, actionlint: the same gates as `security.yml` |
| `docker compose -f docker-compose.yml -f docker-compose.dast.yml up -d --build --wait` then `./scripts/dast-scan.sh` | OWASP ZAP API scan of your local app |
| `./scripts/sign-local.sh` | SBOM + cosign sign/attest/verify + tamper test with a throwaway local registry |

Windows: run the scripts from Git Bash. Results: `docs/security/SCAN-RESULTS-*.md`.

## Real test gateways (optional)

`FORTPAY_GATEWAY=razorpay` (+ `RAZORPAY_KEY_ID=rzp_test_...`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`) or
`FORTPAY_GATEWAY=stripe` (+ `STRIPE_SECRET_KEY=sk_test_...`, `STRIPE_WEBHOOK_SECRET=whsec_...`) in `.env`. Needs free
test accounts, everything works with the default fake gateway.

## The pentest

| Command | Does |
|---------|------|
| `docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml -f pentest/docker-compose.pentest.yml up -d --build --wait` then `python3 pentest/attack.py --pass 1` | 36 cases with only the login limit raised |
| `docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml up -d --wait` then `python3 pentest/attack.py --pass 2` | the 4 rate-limit cases with real limits |

Details: `pentest/README.md`. Report: `docs/security/PENTEST-REPORT.md`. Checklist: `pentest/TEST-PLAN.md`.

## Measured results

Measured on a 4-vCPU Linux machine with 15 GB RAM on 28 and 29 December 2026.

| What | Result |
|------|--------|
| Automated tests | 209 Java, 14 risk model, 13 alerter and 8 Terraform test runs passing |
| Penetration test | 40 scripted cases; 10 findings, all fixed; retest 38 pass, 0 findings, 2 informational |
| Attack detection | 10 of 10 staged attacks alerted, 0 alerts from 120 normal users; attack to email median 18.3 s |
| Fraud model (24,000 held-out **synthetic** transfers) | PR AUC 0.972, against 0.878 for a logistic regression baseline |
| Transfer latency with rules and model | p50 19.0 ms, p95 43.2 ms |
| Web application firewall | 25 of 30 attack requests blocked at the edge, 0 of 11 normal steps blocked |
| Shared rate limit, 2 instances, limit 20 | in-memory store let 40 through; Redis let 20 through |
| Assistant red team, 21 attacks on a worst-case **stand-in** model | 20 succeed with the guardrails off, 2 with them on |
| Double-spend race, 20 parallel Rs 10 sends from Rs 100 | exactly 10 succeed, balance never negative |

## Limits

- Nothing was deployed to AWS; the Terraform setup was validated, scanned and tested against a mocked provider only.
- The fraud model has only seen synthetic data, and the assistant was measured with a stand-in, not a real language model.
- The real Razorpay and Stripe test APIs were not called; Stripe requests are checked against `stripe-mock`.
- The PCI DSS and DPDP maps are self-made and were never assessed by an auditor or a lawyer.
- [docs/security/issues/](docs/security/issues/) lists what a real launch would still need.
