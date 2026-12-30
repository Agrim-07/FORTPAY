# Security scan results, part 4 (29 Dec 2026)

Run on the build machine against the part-4 code (tag `part-4`).

| Gate | Result |
|------|--------|
| Gitleaks (git history, 3 commits) | first run: 2 hits, both `Idempotency-Key:` header values in `docs/api-requests.http` and `pentest/BURP-GUIDE.md` (request ids, not secrets; earlier parts scanned the folder, not git history, which is why they never showed). Added a reviewed allowlist entry for that header in `.gitleaks.toml`. Rerun: **0 leaks** |
| Trivy, SBOM (92 Java components) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy, Python dependencies (`siem/`) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy config (Dockerfiles incl. `siem/alerter/Dockerfile`) | **0** misconfigurations |
| Checkov (Dockerfiles, GitHub Actions incl. the new `siem` job) | 196 + 220 checks passed, **0 failed** |
| actionlint | **0** findings |
| FortPay's Semgrep rules + rule tests | **0** findings (public packs not run: semgrep.dev is blocked here) |

Notes: Trivy needed the build machine's proxy CA mounted to download its database (`--network host`, `SSL_CERT_FILE`);
`scripts/security-scan.sh` is unchanged and works as-is on a normal network.
