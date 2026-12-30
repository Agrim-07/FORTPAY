# Scan results after part 3's fixes (28 Dec 2026, build machine)

Rerun of part 2's gates on the part-3 code, to show the pentest fixes didn't add anything the scanners object to.

| Gate | Tool and how it ran here | Result |
|------|--------------------------|--------|
| DAST | OWASP ZAP 2.17.1 API scan (`scripts/dast-scan.sh`) against Docker Compose with `docker-compose.dast.yml` (limits raised) | 114 rules passed, 0 failed, 1 warning: "Unexpected Content-Type" (100001) on two junk query strings that get Spring's 400, the same as part 2 (accepted in `.zap/rules.tsv`). Report: `reports/zap-api-scan-2026-12-28-part3.html` |
| Secrets | Gitleaks 8.30.1, `gitleaks dir` on the project folder with `.gitleaks.toml` (no Git history here) | no leaks. The published dev keys quoted in `ProdSafetyCheckTest` are the same values already allowlisted; `ProdSafetyCheck` itself holds only SHA-256 fingerprints |
| SCA | Trivy 0.77.0 on the CycloneDX SBOM (`target/classes/META-INF/sbom/application.cdx.json`, 92 components) | 0 HIGH/CRITICAL with a fix |
| SAST | Semgrep (pip install) with FortPay's 6 rules; `semgrep --test semgrep-rules/` | 6/6 rule tests pass; 0 findings on the code. Public packs (`p/java`, `p/owasp-top-ten`, `p/secrets`) not run: semgrep.dev is blocked from the build machine; they run in CI |
| Code quality | Checkstyle, PMD, CPD, SpotBugs in `mvn verify`; ruff for Python (`ruff.toml`) | 0 findings. During the build SpotBugs flagged EI_EXPOSE_REP in the first version of `RequestSizeLimitFilter` (a cached stream returned from a getter); fixed by sharing an `AtomicLong` counter instead |

Not rerun: Checkov, actionlint and Trivy config (no Docker/workflow/IaC changes in part 3 except comments and the two
compose overrides), the image scan and cosign (no image published).

**What the scanners say about the pentest:** none of them found any of the ten findings, before or after. Scanners
check for known patterns; the findings were about limits, URL handling and business rules.
