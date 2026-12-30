# ISSUE-014 (Medium, T64, open): the SIEM demo runs Elasticsearch without security

**Risk:** L2 x I2 = 4. `docker-compose.siem.yml` sets `xpack.security.enabled=false` so the stack starts with one command.
Anyone who can reach port 9200 can read or delete every audit event (user ids, IPs, cities).
**Today:** the ports are published on 127.0.0.1 only; audit lines hold ids and amounts, never emails or names (part 5 correction: transfer lines always carried the amount).
**Fix for a real deployment:** security on (TLS, a `fortpay_writer` user for Filebeat that can only write
`fortpay-audit-*`, a read-only user for the alerter and Kibana), the SIEM on another host or network, snapshots to
object storage with retention (part 6 Terraform; part 8 retention policy).
