# ISSUE-021 (Medium, T104, open): DPDP gaps that need product work, not just code

**Risk:** L2 x I2 = 4 (regulatory). Found while mapping FortPay to the DPDP Act and Rules (docs/compliance/DPDP-MAP.md):
1. **No notice or consent record.** Registration doesn't show a privacy notice or record which version the customer
   accepted, when, and how to withdraw (s.5, s.6, Rule 3).
2. **No correction.** A customer can't change their name or email (s.12).
3. **No 48-hour notice before FortPay erases on its own** (Rule 8): nothing deletes an inactive account yet; when it
   does, it must warn the customer first.
4. **No grievance contact or process** (s.8(10), s.13), **no age check** (s.9).
5. **Ops reads aren't audited.** SUPPORT can read a customer's audit trail without that read being logged (also PCI
   DSS 10.2.1.1).
**Fix:** a `consents` table (user, notice version, given_at, withdrawn_at) and a notice screen; `PATCH /api/me`;
an inactive-account job that emails, waits 48 hours, then closes; an `OPS_READ` audit event in `OpsService`.
**When:** before the DPDP Rules' obligations start (about May 2027) and before launch.
