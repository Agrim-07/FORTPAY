# ISSUE-004 (CLOSED in part 3; was Medium, T19, accepted for now): "Send money" reveals whether an email is registered

**Risk:** L3 x I1 = 3. A logged-in user can test emails one by one.
**Why accepted:** users must be told when a recipient is wrong. **Later:** rate-limit `/api/transfers` per user
and alert on many distinct `recipient_not_found` results (Module 5).

**Closed in part 3 (28 Dec 2026), pentest finding PT-03:** `RecipientProbeGuard` allows 5 unknown recipients per user per hour, then refuses every transfer from that user with 429 for the rest of the hour. Test: `AbuseLimitsTest`.
