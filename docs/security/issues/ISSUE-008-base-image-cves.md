# ISSUE-008 (High until verified, T39): Confirm the base-image CVE fix

**Found:** Trivy image scan on 28 Dec 2026: `eclipse-temurin:21-jre-alpine` (Alpine 3.24.4) had 19 HIGH,
22 MEDIUM, 13 LOW vulnerabilities in OS packages (busybox, sqlite-libs, ssl_client...), all with fixed versions
available. FortPay's own Java libraries had 0.
**Fix applied:** the Dockerfile's runtime stage now runs `apk upgrade --no-cache`.
**Not verified:** the build machine could not reach Alpine's package server, so the upgraded image was not built
or re-scanned there. Verify on your PC:
`docker build -t fortpay:check .` then
`docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image --severity HIGH,CRITICAL --ignore-unfixed fortpay:check`
(expected: 0). In CI the release workflow's Trivy gate does this on every release.
**Longer term:** a smaller base with fewer packages (distroless or a "minimal" image) means fewer CVEs to chase.
