#!/usr/bin/env bash
# ======================================================================================
# sign-local.sh: practise Module 3's supply-chain steps on your own machine, with no accounts and no internet
# registry. It builds the FortPay image, pushes it to a throwaway local registry, makes a CycloneDX SBOM of the
# image (Syft), signs the image and attaches the SBOM as a signed attestation (cosign, with a local key pair),
# verifies both, then TAMPERS with the image and shows that verification now fails.
# The real release (release.yml) signs "keyless" with GitHub's identity instead of a key file.
# Needs Docker. Windows: run it from Git Bash. Everything it creates is deleted at the end.
# ======================================================================================
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
REGISTRY="localhost:5000"
IMAGE="$REGISTRY/fortpay:local"
COSIGN=(docker run --rm --network host -e COSIGN_PASSWORD=local-practice-only -v "$WORK:/work" -w /work chainguard/cosign:latest)
OFFLINE=(--use-signing-config=false --tlog-upload=false)   # local practice: no public transparency log

cleanup() { docker rm -f fortpay-practice-registry >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

echo "1. Local registry and image"
docker run -d --name fortpay-practice-registry -p 127.0.0.1:5000:5000 registry:2 >/dev/null
docker build -q -t "$IMAGE" "$ROOT" >/dev/null
docker push -q "$IMAGE" >/dev/null
DIGEST=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" | grep "$REGISTRY")
echo "   pushed $DIGEST"

echo "2. Image SBOM (Syft, CycloneDX)"
docker run --rm --network host -v "$WORK:/out" anchore/syft:v1.58.0 "$IMAGE" -o cyclonedx-json=/out/image.cdx.json -q

echo "3. Key pair, signature and signed SBOM attestation"
"${COSIGN[@]}" generate-key-pair >/dev/null
"${COSIGN[@]}" sign --yes --key cosign.key "${OFFLINE[@]}" --allow-insecure-registry "$DIGEST"
"${COSIGN[@]}" attest --yes --key cosign.key "${OFFLINE[@]}" --type cyclonedx --predicate image.cdx.json --allow-insecure-registry "$DIGEST"

echo "4. Verify (should PASS)"
"${COSIGN[@]}" verify --key cosign.pub --insecure-ignore-tlog=true --allow-insecure-registry "$DIGEST" >/dev/null && echo "   signature OK"
"${COSIGN[@]}" verify-attestation --key cosign.pub --insecure-ignore-tlog=true --type cyclonedx \
  --allow-insecure-registry "$DIGEST" >/dev/null && echo "   SBOM attestation OK"

echo "5. Tamper: push a different image under the same tag, then verify the tag (should FAIL)"
printf 'FROM %s\nRUN echo tampered > /tmp/tampered\n' "$IMAGE" | docker build -q -t "$IMAGE" - >/dev/null
docker push -q "$IMAGE" >/dev/null
if "${COSIGN[@]}" verify --key cosign.pub --insecure-ignore-tlog=true --allow-insecure-registry "$IMAGE" >/dev/null 2>&1; then
  echo "   UNEXPECTED: tampered image verified"; exit 1
fi
echo "   tampered image refused: no valid signature for its new digest"
