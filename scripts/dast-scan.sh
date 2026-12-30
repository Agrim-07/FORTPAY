#!/usr/bin/env bash
# ======================================================================================
# dast-scan.sh: run OWASP ZAP's API scan against a FortPay that is ALREADY running on http://localhost:8080
# (start it with: docker compose -f docker-compose.yml -f docker-compose.dast.yml up -d --build --wait).
# ZAP imports docs/openapi.yaml, sends passive + active checks to every endpoint, writes reports to zap-out/
# and exits non-zero if a rule marked FAIL in .zap/rules.tsv fires.
# Windows: run it from Git Bash. Only ever point it at YOUR OWN local app: scanning someone else's site
# without written permission is illegal.
# ======================================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1            # Git Bash on Windows: don't rewrite /zap/wrk into a Windows path

ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable:2.17.1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/zap-out"
cp "$ROOT/docs/openapi.yaml" "$ROOT/.zap/rules.tsv" "$ROOT/zap-out/"
chmod 777 "$ROOT/zap-out"            # the ZAP container runs as user "zap" and writes its reports here

# --network host: ZAP reaches the app on localhost:8080. -I: warnings alone don't fail the run.
docker run --rm --network host -v "$ROOT/zap-out:/zap/wrk:rw" "$ZAP_IMAGE" \
  zap-api-scan.py -t /zap/wrk/openapi.yaml -f openapi -O http://localhost:8080 \
  -c rules.tsv -r zap-report.html -J zap-report.json -I
