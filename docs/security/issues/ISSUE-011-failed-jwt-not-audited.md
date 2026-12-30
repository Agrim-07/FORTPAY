# ISSUE-011 (CLOSED in part 4; was Low, T51): failed token checks leave no audit trace

**Risk:** L2 x I1 = 2. A burst of forged, expired or revoked JWTs gets 401 from Spring Security's resource-server filter
but writes nothing to `audit_events`. A token-guessing or stolen-token campaign is invisible.
**Why not just audit them:** a database row per bad token would let strangers flood the audit table (the lesson of
PT-06). **Fix (Module 5):** an `AuthenticationEntryPoint` that logs a structured `TOKEN_REJECTED` line (reason, IP,
token id if present) to the `AUDIT` logger only, shipped to the SIEM, with a Sigma rule for bursts.

**Closed in part 4 (29 Dec 2026):** `AuditingEntryPoint` logs `TOKEN_REJECTED` (reason, IP, path; never the token) to the `AUDIT` logger only, no table row. Sigma rule `fortpay_token_rejected_burst` (30 in 1 minute per IP). Tests: `AuditJsonTest`. The same was done for 403s (`ACCESS_DENIED`).
