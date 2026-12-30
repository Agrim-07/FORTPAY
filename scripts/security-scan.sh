#!/usr/bin/env bash
# ======================================================================================
# security-scan.sh: run Module 3's static security gates on your own machine, the same tools and versions as
# .github/workflows/security.yml, so you can fix problems BEFORE you push. Needs only Docker (and Maven/Java 21
# for the SBOM step). Windows: run it from Git Bash.
#   ./scripts/security-scan.sh            all gates
#   ./scripts/security-scan.sh semgrep    one gate: semgrep | gitleaks | trivy | checkov | actionlint
# Exit code 0 = every gate passed. Reports go to security-out/.
# Note: the Semgrep public rule packs (p/java ...) are downloaded from semgrep.dev; FortPay's own rules are local.
# ======================================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1    # Git Bash on Windows: don't rewrite /src into a Windows path

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/security-out"
mkdir -p "$OUT"
failed=()

semgrep_gate() {
  docker run --rm -v "$ROOT:/src" -w /src semgrep/semgrep:1.190.0 sh -c '
    semgrep --test semgrep-rules/ &&
    semgrep scan --metrics=off --error --severity ERROR \
      --config p/java --config p/owasp-top-ten --config p/secrets --config semgrep-rules/fortpay-rules.yml \
      --json --output security-out/semgrep.json'
}

gitleaks_gate() {
  docker run --rm -v "$ROOT:/repo" zricethezav/gitleaks:v8.30.1 \
    git /repo --config /repo/.gitleaks.toml --redact --exit-code 1 --report-path /repo/security-out/gitleaks.json
}

trivy_gate() {
  (cd "$ROOT" && mvn -B -q -DskipTests package) || return 1
  docker run --rm -v "$ROOT:/src" -v trivy-cache:/root/.cache aquasec/trivy:0.77.0 \
    sbom /src/target/classes/META-INF/sbom/application.cdx.json \
    --severity HIGH,CRITICAL --ignore-unfixed --ignorefile /src/.trivyignore --exit-code 1 &&
  docker run --rm -v "$ROOT:/src" -v trivy-cache:/root/.cache aquasec/trivy:0.77.0 \
    config /src --severity HIGH,CRITICAL --exit-code 1 --skip-dirs /src/infra/terraform/insecure
}

checkov_gate() {
  docker run --rm -v "$ROOT:/src" bridgecrew/checkov:3.4.18 --directory /src --config-file /src/.checkov.yaml
}

actionlint_gate() {
  docker run --rm -v "$ROOT:/repo" -w /repo rhysd/actionlint:1.7.12
}

if [ $# -gt 0 ]; then gates=("$@"); else gates=(semgrep gitleaks trivy checkov actionlint); fi
for gate in "${gates[@]}"; do
  echo "=== $gate ==="
  if "${gate}_gate"; then echo "PASS: $gate"; else echo "FAIL: $gate"; failed+=("$gate"); fi
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "Failed gates: ${failed[*]}"
  exit 1
fi
echo "All security gates passed."
