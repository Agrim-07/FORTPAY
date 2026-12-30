# ISSUE-013 (Medium, T67, open): no admin way to reverse a fraudulent transfer

**Risk:** L2 x I2 = 4. During an account takeover (playbook PB-01) the attacker's transfer lands in a mule account.
Freezing the mule stops it moving on, but getting the money back needs a hand-written correcting ledger entry, which is
slow and error-prone at 2 a.m.
**Fix:** `POST /api/ops/transfers/{id}/reverse` that posts a REVERSAL entry (new entry kind) from the receiver back to the
sender, only while the receiver is frozen, with two-person approval (a second admin confirms) and an audit row each.
**When:** with the fraud engine (part 5) or later.
