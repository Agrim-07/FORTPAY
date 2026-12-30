# ISSUE-015 (Low, found by tabletop TT-01, open): the real owner can't log in right after recovery

**Risk:** L3 x I1 = 3 (Low; availability, not security). FortPay sends at most 3 login codes per email per 15 minutes.
During an account takeover the attacker's own code requests use up that allowance, so when the responder unfreezes the
account (playbook PB-01 step 5) the owner asks for a code and gets nothing for up to 15 minutes, with no message saying
why (by design, "send code" never says whether a code was sent).
**Fix options:** (a) unfreezing also clears the email's code-request window (needs a `cleared_at` column, since
otp_challenges rows are evidence); (b) the playbook tells the responder to wait 15 minutes before calling the owner back.
**Today:** (b) is in PB-01 step 5.
