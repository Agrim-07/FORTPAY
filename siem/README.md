# FortPay SIEM (part 4, Module 5: detect and respond)

FortPay writes every security event as one JSON line (Elastic Common Schema). This folder ships those lines to
Elasticsearch, runs detection rules on them, and sends alerts.

```
app (AuditLine) --> logs/audit.json --> Filebeat --> Elasticsearch <-- Kibana (look around)
                                                          ^
                                    alerter (Sigma rules) -+--> email (Mailpit) / Discord / alerts index
```

| Folder / file | What it is |
|---------------|------------|
| `rules/` | 16 Sigma rules: 10 alerting (6 correlations + 4 single-event), 6 building blocks. Each has MITRE ATT&CK tags |
| `alerter/` | Python service: pySigma turns each rule into an Elasticsearch query; runs them every 30 s; 13 tests |
| `filebeat/filebeat.yml` | ships `audit.json` line by line |
| `simulate.py` | normal users + 10 attacks against your local stack; measures what was caught and how fast |
| `tabletop.py` | tabletop exercise TT-01 (account takeover) played for real, step by step through playbook PB-01 |
| `results/` | what the two scripts measured on the build machine |

## Run it

```bash
cp .env.example .env
docker compose -f docker-compose.yml -f docker-compose.siem.yml up -d --build --wait
```

Needs about 3 GB of free RAM. Then:

- Kibana: http://localhost:5601 > Discover > create a data view for `fortpay-audit-*` (time field `@timestamp`), and
  one for `fortpay-alerts`.
- Alert emails: http://localhost:8025 (Mailpit), addressed to `security@fortpay.local`.
- Alerter log: `docker compose -f docker-compose.yml -f docker-compose.siem.yml logs -f alerter`.
- Stage the attacks: `pip install -r siem/requirements-sim.txt` then `python siem/simulate.py --users 25`
  (Windows: Git Bash, because it calls `scripts/grant-role.sh`).

Stop with `docker compose -f docker-compose.yml -f docker-compose.siem.yml down` (add `-v` to delete the data).

## The rules

| Rule | Fires when | ATT&CK | Playbook |
|------|-----------|--------|----------|
| login code brute force | 10+ wrong login codes from one IP in 5 min | T1110 | PB-01 |
| authenticator code guessing | 5+ wrong authenticator codes from one IP in 5 min | T1110 | PB-01 |
| impossible travel | one account logs in from 2+ countries within 2 h (alert shows route, distance, speed) | T1078 | PB-01 |
| refresh token used twice | a used refresh token comes back (stolen session) | T1550.001 | PB-01 |
| frozen account still being used | login or money move on a frozen account | T1078 | PB-01 |
| burst of rejected tokens | 30+ rejected/missing tokens from one IP in 1 min (ISSUE-011) | T1595, T1550.001 | PB-02 |
| forged payment webhooks | 5+ bad webhook signatures from one IP in 5 min | T1565.002 | PB-02 |
| role changed (privilege change) | any role change | T1098 | PB-02 |
| customer probing the ops API | a logged-in user calls an endpoint their role forbids | T1068 | PB-02 |
| mass refund | one account sends 5+ refunds in 10 min | T1657 | PB-03 |

Check the rules without Elasticsearch: `cd siem/alerter && python -m alerter check-rules` (needs
`pip install -r requirements.txt`), tests: `python -m pytest tests`.

## Why these tools

- **Sigma** is the open, vendor-neutral format for detection rules: the same files convert to Splunk, Microsoft
  Sentinel, Wazuh or Elasticsearch queries. Writing rules as Kibana-only searches would lock them to one product.
- **Elasticsearch + Kibana** (the free basic licence) store and show the events; their built-in scheduled detection
  rules need the security features switched on and a paid tier for some rule types, so a 200-line alerter does the
  scheduling instead.
- **Filebeat** is Elastic's own log shipper: it remembers its place in the file, retries when Elasticsearch is down
  and never drops a line it can't parse.
- **Wazuh** was the other option the project plan named. It is a full SIEM + host agent (file integrity, OS logs);
  more than FortPay needs for application events, and much heavier to run on a laptop.

## Going to production (not done here)

Security on in Elasticsearch (TLS, a write-only user for Filebeat, read-only users for the alerter and Kibana,
ISSUE-014); the SIEM on its own machine or managed service, never on the app's host; index lifecycle (hot 30 days,
then snapshots kept 12 months: PCI DSS 10.5.1, part 8); the alerter's state (what it already alerted) in a small
database so a restart doesn't re-alert; a real GeoIP database (MaxMind GeoLite2) instead of `demo-ranges.csv`.
