# TABLETOP-01: account takeover, played against the real stack (29 Dec 2026)

A **tabletop exercise** walks a team through an imagined incident to test a playbook before a real one happens. This
one was not only talked through: `siem/tabletop.py` played every step against the running local stack (app,
Elasticsearch, Filebeat, alerter, Mailpit), so the machine times below are measured. The responder's steps were
scripted, so **human thinking time is zero here**; in a real incident each decision takes minutes (see "Reading the
numbers"). Raw timeline: `siem/results/tabletop-01.json`.

## Scenario

Priya (Haridwar) has Rs 5,000 in FortPay. Her email password was phished, so the attacker can read her inbox, and
FortPay's login codes arrive by email. She has no authenticator app turned on. The attacker logs in from Frankfurt and
sends money to a mule account. The on-call responder is an ADMIN logged in with an authenticator code.

## Timeline (seconds after the exercise started)

| t (s) | Who | What happened |
|------:|-----|---------------|
| 13.1 | setup | victim funded, mule account created, responder logged in |
| 13.2 | attacker | logs in from Frankfurt with a code read from the victim's inbox |
| 13.2 | attacker | sends Rs 1,500 to the mule: **201 Created** (money gone) |
| 35.3 | SIEM | email alert: *impossible travel*, route Haridwar to Frankfurt, 6,083 km in about a minute |
| 35.3 | responder | PB-01 step 1: reads the account's audit trail (8 events: the Frankfurt login and transfer stand out) |
| 35.3 | responder | PB-01 step 2: freezes the account; every session ends |
| 35.4 | attacker | tries a second Rs 1,500 transfer: **401** (session gone); logs in again with a fresh code: **403 account_frozen** |
| 65.5 | SIEM | email alert: *frozen account still being used* (the attacker still reads the inbox) |
| 65.5 | responder | PB-01 step 3: confirms the owner's own old session is dead too |
| 75.8 | responder | PB-01 step 5: unfreezes after "calling the owner"; the owner asks for a code and **gets none** |

## What went well

- **Detection worked without tuning**: 22 seconds from the fraudulent transfer to the alert email, most of it the
  alerter's 30-second schedule.
- **Containment was one call** and immediate: the attacker's next request already failed (part 3's session check +
  part 4's freeze).
- The *frozen account still being used* alert told the responder something new: the inbox is still compromised, so
  unfreezing before the owner fixes their email would hand the account straight back.

## What went wrong (and the fixes)

| # | Finding | Fix |
|---|---------|-----|
| 1 | The first transfer completed 22 s **before** the alert: detection after the fact can't stop the first theft | Part 5: a fraud check BEFORE the transfer (new device + new recipient + large amount = step-up or block) (ISSUE-002) |
| 2 | Getting the Rs 1,500 back from the mule needs a hand-written ledger entry | ISSUE-013: admin reversal with two-person approval |
| 3 | After unfreezing, the owner got no login code: the attacker's requests used up the email's 3-codes-per-15-minutes allowance, and "send code" deliberately never says why | ISSUE-015; PB-01 step 5 now warns the responder to expect up to 15 minutes |
| 4 | The alert email showed the city and distance but not the amount sent; the responder had to open the audit trail to see money had moved | Later: add "money moved since the suspicious login" to impossible-travel alerts |

## Reading the numbers

- Machine time from fraudulent login to alert: **22.1 s**. Expect 5 to 35 s: the alerter runs every 30 s and
  Filebeat ships within about 1 s.
- Human time is missing: a real responder needs to notice the email, read the trail, decide and act. If that takes 10
  minutes, the attacker gets 10 minutes of transfers. That is the strongest argument for finding 1.

## Lessons for the interview

Detection is necessary but slow; prevention (part 5's fraud check) is what stops the first loss. A playbook earns its
keep in the small details nobody thinks of in the moment: freeze the mule too, don't unfreeze while the inbox is
still compromised, warn the owner about the code cap.
