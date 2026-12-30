# The local edge (part 6)

`docker-compose.edge.yml` puts the OWASP ModSecurity Core Rule Set image (nginx + ModSecurity v3 + CRS 4.32) in front
of FortPay, the local stand-in for the cloud's load balancer + AWS WAF (`infra/terraform/aws/edge.tf`).

```bash
./scripts/make-dev-cert.sh
docker compose -f docker-compose.yml -f docker-compose.edge.yml up -d --build --wait            # one app instance
docker compose -f docker-compose.yml -f docker-compose.edge.yml up -d --build --wait --scale app=2   # two
export REQUESTS_CA_BUNDLE=$PWD/edge/certs/server.crt
python edge/test_edge.py --mode transport     # (pip install -r siem/requirements-sim.txt first)
```

| File | What it does |
|------|--------------|
| `proxy_backend.conf.template` | The image's proxy settings with one change: X-Forwarded-For is REPLACED by the real client address, never passed on |
| `cors.conf.template` | Removes the image's wildcard CORS headers (FortPay is not called from other websites) |
| `rules/fortpay-before-crs.conf` | FortPay's own WAF settings: allow PUT (the ops API's role change), nothing else |
| `test_edge.py` | Transport, false positives, attack corpus, shared rate limits, latency; writes `results/` |
| `certs/` | The self-signed certificate (git-ignored, made by `scripts/make-dev-cert.sh`) |

Results on the build machine (29 Dec 2026), in `results/`:

| Test | Result |
|------|--------|
| transport | HTTP -> 301 to HTTPS; TLS 1.2 and 1.3 accepted, 1.0 and 1.1 refused by the edge; HSTS on; no Server or CORS header; a forged X-Forwarded-For (Frankfurt) was logged as the real address |
| normal | 11 normal steps (register, top-up, transfer with a note full of quotes and &, idempotent replay, refund, authenticator setup, a fraud-held payment, logout): **0 blocked by the WAF** |
| attacks | 30 attack requests: **25 blocked by the WAF (403)**; the other 5 were still refused, by nginx (TRACE 405, a smuggling-style Transfer-Encoding 501) or by the app (400/401) |
| shared-limit | 2 app instances, 40 login-code requests from one IP, limit 20 a minute: memory store 40 accepted, **Redis store 20 accepted**, Redis stopped 40 accepted (each instance falls back to its own 20) |
| latency | 200 `GET /api/wallet` each, warm: direct p50 4.2 ms / p95 5.4 ms; through the edge (TLS + WAF) p50 7.1 ms / p95 8.1 ms |

`pentest/attack.py` (part 3) was also run through the edge: its expectations are the app's own answers, so the
WAF's earlier 403s show up as "findings" there (SQL injection stopped at the edge instead of by the app). That run is
not kept; `test_edge.py --mode attacks` is the edge's own test.
