# ISSUE-001 (High, T20): Traffic is not encrypted (no TLS termination in part 1)

**Risk:** L2 x I3 = 6 (High). Tokens, codes and amounts travel in clear text if the app is exposed without HTTPS.
**Today:** Compose publishes the API on 127.0.0.1 only; HSTS header is already sent.
**Fix (Module 6 / deployment):** put Caddy or an API gateway in front with automatic HTTPS; redirect HTTP to HTTPS;
set `server.forward-headers-strategy` (already in the prod profile).
**Done when:** a request over plain HTTP is redirected; SSL Labs grade A; a test or script checks it.

## Closed in part 6 (29 Dec 2026)

- **Locally:** `docker-compose.edge.yml` puts nginx + ModSecurity in front of the app. Plain HTTP answers only
  `301` to HTTPS; HTTPS accepts TLS 1.2 and 1.3 and refuses 1.0 and 1.1 ("alert protocol version"); the app sends HSTS
  because it now sees the request as HTTPS; the app's port is no longer published at all.
  Proof: `edge/results/transport.json` (run by `edge/test_edge.py --mode transport`).
- **In AWS (as code, not deployed):** the load balancer's port 80 only redirects, port 443 uses
  `ELBSecurityPolicy-TLS13-1-2-Res-2021-06`; `terraform test` checks both (`infra/terraform/aws/tests`).
- **Not done:** an SSL Labs grade needs a public address and a real certificate (nothing was deployed). The local
  certificate is self-signed (`scripts/make-dev-cert.sh`).
