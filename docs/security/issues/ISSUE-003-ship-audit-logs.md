# ISSUE-003 (CLOSED in part 4; was Medium, T22): Audit trail lives only in the app database

**Risk:** L1 x I3 = 3. A database superuser could drop the append-only trigger and delete rows.
**Fix (Module 5):** ship the `AUDIT` logger to Wazuh/ELK; write Sigma rules for brute force (LOGIN_OTP_FAILED bursts),
refresh-token reuse, invalid webhook signatures.

**Closed in part 4 (29 Dec 2026):** `AuditLine` writes every audit event as one ECS JSON line (`logs/audit.json`, `logback-spring.xml`); Filebeat ships it to Elasticsearch; 16 Sigma rules in `siem/rules/` (brute force, refresh-token reuse and invalid webhook signatures included) run in the alerter. Measured: all 10 staged attacks alerted, 15.8 to 19.6 s after they started (two runs) (`siem/results/`).
