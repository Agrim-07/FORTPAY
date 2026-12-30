# ISSUE-006 (CLOSED in part 3; was Medium, T30, partly mitigated): "Send code" is still a few milliseconds slower for real accounts

**Risk:** L2 x I2 = 4. Part 2 moved email delivery off the request thread, which removed the big difference
(an SMTP round trip, 100+ ms on a real mail server). Measured on 28 Dec 2026 with Docker Compose: 5 requests for a
real account took 7 to 18 ms, 5 for unknown emails 4.5 to 6.8 ms, because a real account still writes the code row
and an audit row. With many samples an attacker could still guess which emails have accounts.
**Fix options:** do the same database work for unknown emails (store a dummy challenge), or pad every answer to a
fixed minimum time, or queue the whole "issue a code" step (transactional outbox) so the request only writes one row.
**Test to add:** compare median times of the two paths over 200 requests; fail if they differ by more than 2 ms.

**Closed in part 3 (28 Dec 2026), pentest finding PT-08:** `ResponseTimeFloor` pads register and send-code to at least 100 ms. Measured: medians 106.34 vs 106.27 ms (gap 3.09 ms before). Test: `OtpTimingTest`.
