# Security scan results, part 6 (29 Dec 2026)

Run on the build machine against the part-6 code (tag `part-6`).

| Gate | Result |
|------|--------|
| Gitleaks (git history) | first run: 2 hits, both the planted fake secrets of the insecure Terraform example (M6, M14). Allowlisted by value (both say they are fake). Rerun: **0 leaks** |
| Trivy, SBOM (107 Java components; 15 new: Lettuce, Netty, Reactor, Bucket4j's Redis module) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy config (Dockerfiles, Compose files, `infra/terraform/aws`) | **0** misconfigurations (4 ignored in the Terraform, each with its reason on the line) |
| Checkov (Dockerfiles, GitHub Actions incl. the new `terraform` job, Terraform) | 239 + 256 + 238 checks passed, **0 failed**; 21 Terraform skips, each with its reason on the line |
| Insecure Terraform example (scanned on its own, kept out of the gates) | Checkov 45 failed; Trivy 23 (1 critical, 11 high, 5 medium, 6 low): the point of the example |
| `terraform test` (mocked AWS provider) | **8 of 8** runs pass |
| actionlint | **0** findings |
| FortPay's Semgrep rules + rule tests (6 of 6) | **0** findings (public packs not run: semgrep.dev is blocked here) |
| Static analysis (`mvn verify`, 145 tests) | 0 Checkstyle, 0 PMD, 0 CPD, 0 SpotBugs; ruff clean on `edge/`, `siem/`, `fraud-model/` |

Found while scanning: with Maven in offline mode (`mvn -o`, how this machine builds), the CycloneDX plugin skips
writing the SBOM and the old file stays in `target/`. Parts 4 and 5 added no Java libraries, so their 92-component
SBOM was still right; part 6's SBOM was rebuilt with a normal (online) `mvn package` before this scan. CI always
builds online.
