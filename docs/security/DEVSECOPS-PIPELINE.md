# FortPay DevSecOps pipeline (Module 3)

Goal: every change is checked for security problems automatically, BEFORE it can reach `main`, and every release
is a scanned, signed image with a list of what is inside it. The checks are "gates": a HIGH problem fails the job,
and with branch protection on `main` ("require status checks to pass") a failed job blocks the merge.

![Pipeline](../diagrams/13-pipeline.png)

## 1. The gates

| Stage | When | Tool (version) | What it looks at | Fails the build on | File |
|-------|------|----------------|------------------|--------------------|------|
| Build + tests + code quality | every push / PR | Maven, JUnit, Checkstyle, PMD, SpotBugs | our code | any failing test or finding | `ci.yml` |
| SAST | every push / PR, weekly | Semgrep 1.190.0 | our source code, without running it | ERROR-severity findings | `security.yml` |
| Secrets | every push / PR, weekly | Gitleaks 8.30.1 | every commit in history | any secret not in the reviewed allowlist | `security.yml`, `.gitleaks.toml` |
| SCA | every push / PR, weekly | Trivy 0.77.0 on the CycloneDX SBOM; Dependabot | the exact library versions in the jar | HIGH/CRITICAL CVE that has a fix | `security.yml`, `dependabot.yml` |
| IaC / config | every push / PR | Trivy config, Checkov 3.4.18, actionlint 1.7.12 | Dockerfile, workflows | HIGH/CRITICAL misconfiguration, broken workflow | `security.yml`, `.checkov.yaml` |
| DAST | PRs to main, nightly | OWASP ZAP 2.17.1 API scan | the RUNNING app, from outside | a rule marked FAIL in `.zap/rules.tsv` | `dast.yml`, `docs/openapi.yaml` |
| Image scan | each release | Trivy image | OS packages + libraries in the image | HIGH/CRITICAL with a fix | `release.yml` |
| SBOM | every build + each release | CycloneDX Maven plugin (jar), Syft (image) | what is inside | (an inventory, not a gate) | `pom.xml`, `release.yml` |
| Signing | each release | cosign (keyless, Sigstore) | the pushed image | signing failure | `release.yml` |

**Why scan the SBOM instead of the source folder for SCA?** The SBOM (Software Bill of Materials) lists the
versions Maven actually resolved, including libraries pulled in by other libraries (transitive dependencies), in a
standard format (CycloneDX). Scanning it checks exactly what ships, and the same file can be handed to customers or
auditors. Spring Boot's parent POM configures the CycloneDX plugin; declaring it in `pom.xml` switches it on, and
the jar carries the SBOM at `META-INF/sbom/application.cdx.json`.

## 2. FortPay's own Semgrep rules (`semgrep-rules/fortpay-rules.yml`)

Public rule packs (`p/java`, `p/owasp-top-ten`, `p/secrets`) catch general mistakes. These six rules guard the
defences that matter most in THIS codebase, so a later change can't quietly undo them:

| Rule | Catches | Why it matters here |
|------|---------|---------------------|
| `fortpay-secret-compared-with-equals` | `signature.equals(expected)` on secret-looking names | timing attack on HMACs/codes (part 1 uses `Crypto.constantTimeEquals`) |
| `fortpay-sql-built-from-variables` | `jdbc.sql("..." + variable)` | SQL injection; part 1 keeps SQL constant and uses `.param()` |
| `fortpay-insecure-random` | `new Random()`, `Math.random()` | predictable codes/tokens |
| `fortpay-login-code-logged` | a logger call with `code`, `otp`, `secret`... as an argument | live codes in logs |
| `fortpay-live-gateway-key` | `sk_live_...`, `rzp_live_...` in any file | real money keys in Git |
| `fortpay-webhook-endpoint-without-signature-check` | a `/api/webhooks/` handler with no signature check | forged "payment succeeded" events |

Each rule has must-match and must-not-match examples in `fortpay-rules.java` / `.generic`; CI runs
`semgrep --test semgrep-rules/` first, so a broken rule fails loudly instead of silently matching nothing.

## 3. Triage: what to do with a finding

1. **Reproduce** it locally: `./scripts/security-scan.sh <gate>`.
2. **Decide**: real problem, or false positive?
3. **Real** -> fix the code (or upgrade the library) in the same pull request. For a CVE with no fix yet: write down
   whether FortPay uses the affected feature, then decide.
4. **False positive or accepted risk** -> suppress it as narrowly as possible, always with a reason and a date:
   - Semgrep: `// nosemgrep: <rule-id> - <reason>` on the line above (see `ConsoleOtpSender`).
   - Gitleaks: a regex for that exact fake value in `.gitleaks.toml` (never a whole folder).
   - Trivy: the CVE id in `.trivyignore` with who/when/why/re-check date.
   - Checkov: `skip-check` in `.checkov.yaml` with a reason.
   - ZAP: `IGNORE` in `.zap/rules.tsv` with a reason.
5. **Never** delete a gate to get a green build. A broad suppression is a finding in itself.

## 4. Supply-chain hardening of the workflows themselves

The pipeline can read all code and, in the release job, publish images, so it is a target too:
- `permissions: contents: read` at the top of every workflow; jobs add only what they need
  (`security-events: write` for SARIF, `packages`/`id-token`/`contents: write` only in the release job).
- No `pull_request_target` trigger: pull requests from forks run without secrets and with a read-only token.
- `persist-credentials: false` on checkout, so later steps can't reuse the job token from `.git/config`.
- Secrets exist only in the release job, which runs only for tags that maintainers push.
- Tools run from pinned image versions; actions are pinned to major versions and watched by Dependabot
  (pinning actions to commit SHAs is ISSUE-007).
- Release images are signed keyless: no long-lived signing key exists that could leak. Verify with:
  `cosign verify ghcr.io/<owner>/<repo>@<digest> --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/release.yml@.*' --certificate-oidc-issuer https://token.actions.githubusercontent.com`

## 5. Run it yourself

| Command | Does |
|---------|------|
| `./scripts/security-scan.sh` | all static gates (Semgrep, Gitleaks, Trivy SBOM + config, Checkov, actionlint) |
| `./scripts/security-scan.sh gitleaks` | one gate |
| `docker compose -f docker-compose.yml -f docker-compose.dast.yml up -d --build --wait` then `./scripts/dast-scan.sh` | ZAP against your local app; report in `zap-out/zap-report.html` |
| `./scripts/sign-local.sh` | SBOM + sign + attest + verify + tamper test, with a throwaway local registry and key |

All need only Docker (plus Java 21/Maven for the SBOM). On Windows use Git Bash.
What ran on 28 Dec 2026 and what it found: [SCAN-RESULTS-2026-12-28.md](SCAN-RESULTS-2026-12-28.md).
