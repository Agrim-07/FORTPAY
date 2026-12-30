# Security scan results, 28 Dec 2026 (FortPay 0.2.0, part 2)

Run on the build machine (4-vCPU Linux VM) with the tool versions pinned in the workflows. "Found" is the first
run; "after triage" is the state in this zip.

| Gate | Found | What it was | After triage |
|------|-------|-------------|--------------|
| Semgrep, FortPay rules (6) | 31 findings | 20 in deliberately buggy practice copies and rule examples, scanned because `.semgrepignore` had comments on the same line as patterns (gitignore syntax doesn't allow that); 1 false positive (`fromAccountId` matched "mac": the name regex was too loose, now camelCase-aware); 5 in test code (fixed-seed `Random`, comparing a known test code); 3 intentional (dev-only console sender prints codes; two tests use made-up `sk_live_`/`rzp_live_` keys to prove they are refused) | **0** (3 suppressed with written reasons; rules scoped to production code where tests are legitimately different). `semgrep --test`: 6/6 rules pass their examples |
| Semgrep public packs (`p/java`, `p/owasp-top-ten`, `p/secrets`) | not run here | the build machine can't reach semgrep.dev | runs in CI |
| Gitleaks (full history) | 30 "leaks" | all fake keys: 3 test keys repeated in 8 practice copies + main tests, made-up Stripe keys in tests and rule examples | **0**: allowlisted by exact fake value (they decode to "TEST-ONLY-fake..."/"DEV-ONLY-fake..."), never by folder. Canary: a random `sk_live_` key committed then deleted IS caught (exit 1) |
| Trivy SBOM (93 packages) | 0 vulnerabilities | Spring Boot 4.2.1 and friends are current | 0. Canary SBOM with log4j-core 2.14.1 -> CVE-2021-44228 and CVE-2021-45046 found, so the scan works |
| Trivy config | 0 | Dockerfile | 0 |
| Checkov | 0 failed | Dockerfile 77 passed, GitHub Actions 200 passed | 0 |
| actionlint | 0 | 4 workflows | 0 |
| ZAP API scan | 0 FAIL, 1 WARN, 114 PASS | imported 23 URLs from `docs/openapi.yaml`, 267 requests; WARN = "Unexpected Content-Type" on `/` with junk parameters (an empty 400/401 body, no data) | accepted (WARN). Report: `reports/zap-api-scan-2026-12-28.html` |
| Trivy image (`eclipse-temurin:21-jre-alpine`, Alpine 3.24.4) | 19 HIGH, 22 MEDIUM, 13 LOW, all fixable; Java libraries 0 | outdated OS packages in the base image (busybox, sqlite-libs, ssl_client...) | Dockerfile now runs `apk upgrade`; **not re-scanned here** (no access to Alpine's package server): ISSUE-008 |
| Final re-run of both gates (after writing the PDFs) | 1 Gitleaks + 1 Semgrep finding | a made-up `sk_live_...` example key typed into the Hands-On Exercises text | example reworded so it no longer contains a key; Git history rewritten (local only, nothing was pushed). Both gates did their job on our own docs |
| Health check (found while testing) | `/actuator/health` = 503 | adding the mail starter added a mail health check; no SMTP server = whole app "down" | mail health check switched off (`management.health.mail.enabled: false`) |

## Supply-chain steps run locally (with a jar built outside Docker, see README)

- CycloneDX SBOM of the jar: 92 components (CycloneDX 1.6). Syft SBOM of the image: 1,385 components.
- Local registry + cosign 3 key pair: `sign` -> `verify` passed; `attest --type cyclonedx` -> `verify-attestation`
  passed; pushed a modified image under the same tag -> `verify` failed with "no signatures found". This is
  what `scripts/sign-local.sh` automates.
- Not run here: keyless signing (needs GitHub's OIDC token, so only inside GitHub Actions), the workflows
  themselves on GitHub, and `scripts/sign-local.sh` end to end (its Docker build step downloads from Maven Central
  inside Docker, which this machine blocks).
