#!/usr/bin/env bash
# Part 6: makes a self-signed TLS certificate for the local edge (docker-compose.edge.yml), valid for localhost only.
# The files go to edge/certs/ (git-ignored: a private key never goes into Git, even a throwaway one).
# Your browser and curl will not trust it (nobody vouches for it): use `curl --cacert edge/certs/server.crt`.
# A real deployment gets its certificate from AWS Certificate Manager instead (infra/terraform/aws/edge.tf).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p edge/certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,DNS:edge,IP:127.0.0.1" \
  -keyout edge/certs/server.key -out edge/certs/server.crt 2>/dev/null
chmod 644 edge/certs/server.key   # the edge runs as an unprivileged user and must read it; local demo only
echo "wrote edge/certs/server.crt and server.key (30 days, localhost)"
