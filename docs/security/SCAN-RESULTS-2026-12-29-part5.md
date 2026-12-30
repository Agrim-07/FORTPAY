# Security scan results, part 5 (29 Dec 2026)

Run on the build machine against the part-5 code (tag `part-5`).

| Gate | Result |
|------|--------|
| Gitleaks (git history, 8 commits) | **0 leaks** |
| Trivy, SBOM (92 Java components) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy, Python dependencies (`fraud-model/requirements.txt`: FastAPI, scikit-learn, pydantic, joblib, uvicorn) | **0** HIGH/CRITICAL vulnerabilities |
| Trivy config (Dockerfiles incl. the new `fraud-model/Dockerfile`) | **0** misconfigurations |
| Checkov (Dockerfiles, GitHub Actions incl. the new `fraud-model` job) | 239 + 240 checks passed, **0 failed** |
| actionlint | **0** findings |
| FortPay's Semgrep rules + rule tests (6 of 6 rule tests pass) | **0** findings (public packs not run: semgrep.dev is blocked here) |
| Static analysis (`mvn verify`) | 0 Checkstyle, 0 PMD, 0 CPD, 0 SpotBugs; ruff clean on `siem/` and `fraud-model/` |

Notes: same proxy setup as part 4 for Trivy. The model file (`fraud-model/model/model.joblib`) is a pickle: no
scanner checks what a pickle does when loaded, which is why the service loads only the copy built into its image
(threat T74).
