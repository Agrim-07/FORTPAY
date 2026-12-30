# Security scan results, part 8 (29 Dec 2026)

Run on the build machine against the part-8 code (tag `part-8`).

| Gate | Result |
|------|--------|
| Gitleaks (git history) | **0 leaks** (the Visa test number 4242... in tests and docs is a public test card, not a secret) |
| Trivy, SBOM (107 Java components; part 8 added no libraries) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy config (Dockerfiles, Compose files, `infra/terraform/aws`) | **0** misconfigurations |
| Checkov (Dockerfiles, GitHub Actions, Terraform) | 239 + 256 + 238 checks passed, **0 failed** (21 Terraform skips, unchanged) |
| actionlint | **0** findings |
| FortPay's Semgrep rules (6) on 188 files | first run: **1 finding**, `fortpay-sql-built-from-variables` in `PrivacyRepository` (a table name joined into a DELETE). The value came from a constant list, so it wasn't exploitable, but the rule is right: fixed with constant SQL strings. Rerun: **0** |
| Static analysis (`mvn verify`, 209 tests) | 0 Checkstyle, 0 PMD, 0 CPD, 0 SpotBugs; ruff clean (labs and challenges excluded: their stubs are unfinished on purpose) |
| stripe-mock contract test | first run caught a request Stripe's API definition doesn't accept (`payment_method_types[]` with `confirm`); fixed before commit |
| Final pentest regression (clean stack, both passes) | **38 of 38** cases pass, 0 findings, 2 informational |

Found while documenting (fixed, with tests): an unknown token at real Stripe would have become 502 instead of 400
`card_token_unknown` (`StripeCardTokensTest`, against a stub); the card-number filter checked only the raw query and
body, so `+`/`%20` in a query and JSON unicode escapes slipped past (`CardDataTest.encodedCardNumbersAreFoundToo`).

Found while building: the first full build had 4 Checkstyle findings (two constructors with 8 and 9 parameters, one
method with cyclomatic complexity 9, one long line). Fixed by design, not by raising the limits: the saved-card lookup
moved into `TopUpAdmission`, and the privacy service split into `DataExportService`, `AccountClosureService` and
`ClosureChecks`.
