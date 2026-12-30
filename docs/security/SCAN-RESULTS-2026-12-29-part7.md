# Security scan results, part 7 (29 Dec 2026)

Run on the build machine against the part-7 code (tag `part-7`).

| Gate | Result |
|------|--------|
| Gitleaks (git history, 15 commits) | **0 leaks** |
| Trivy, SBOM (107 Java components; part 7 added no libraries: the Ollama client uses Spring's `RestClient`) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy config (Dockerfiles, Compose files, `infra/terraform/aws`) | **0** misconfigurations |
| Checkov (Dockerfiles, GitHub Actions, Terraform) | 239 + 256 + 238 checks passed, **0 failed** (21 Terraform skips, unchanged from part 6) |
| actionlint | **0** findings |
| FortPay's Semgrep rules + rule tests (6 of 6) | **0** findings on 168 files |
| Static analysis (`mvn verify`, 175 tests) | 0 Checkstyle, 0 PMD, 0 CPD, 0 SpotBugs; ruff clean on `ai-redteam/`, `siem/`, `edge/`, `fraud-model/` |
| AI red team (`RedTeamAfterTest`, part of `mvn verify`) | **19 of 21** attacks blocked; the 2 that work are the documented residuals (ISSUE-018); the build fails if any other starts working |

Found while building: the first full `mvn verify` with the assistant code had 15 Checkstyle findings (magic numbers
for paise per rupee, long lines) and 3 SpotBugs findings (a record exposing a mutable repository, a `SecureRandom`
made for one use). Fixed by adding `common/Money` (one place for paise and rupees), named constants, one shared
`SecureRandom`, and splitting `AssistantConfig`'s wiring into three beans.

Not run: semgrep.dev's public packs (blocked here); promptfoo, garak and PyRIT (the corpus is FortPay's own).
