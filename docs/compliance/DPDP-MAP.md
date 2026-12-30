# India's DPDP Act 2023 and DPDP Rules 2025: FortPay map (part 8)

The Digital Personal Data Protection Act 2023 is India's general privacy law. Its Rules were notified on
14 November 2025 and most obligations start 18 months later (about May 2027). In the Act's words, FortPay is a
**Data Fiduciary** (it decides why and how personal data is processed), each customer is a **Data Principal**, and
the gateways, AWS and the email provider are **Data Processors** working on FortPay's instructions.
Sources read for this page: the Government of India's PIB backgrounder on the Rules (Nov 2025) and a published
summary of the Rules (SCC Online, Dec 2025). Check the gazetted text before relying on any date or number here.

| Obligation | Where in the law | FortPay | Status |
|------------|------------------|---------|--------|
| A clear notice of what is collected and why, before consent | s.5, Rule 3 | The data inventory lists every item and purpose (`DATA-INVENTORY.md`); there is no app screen to show it yet | Gap (needs a sign-up screen) |
| Consent: free, specific, informed, and as easy to withdraw as to give | s.6 | Registration is the only consent today; no consent record (what was shown, when, version) | Gap ([ISSUE-021](../security/issues/ISSUE-021-dpdp-notice-consent-inactive-erasure.md)) |
| Legitimate uses without consent (law, fraud prevention) | s.7 | The ledger and audit logs are kept because the law requires money records (PMLA) and for security, not on consent | Met (documented) |
| Reasonable security safeguards (encryption, access control, logs, backups) | s.8(5), Rule 6 | Parts 1 to 7: encryption at rest and in transit, MFA, least privilege, audit trail, SIEM | Met (in code) |
| Tell the Board and every affected person about a breach | s.8(6), Rule 7 | Playbooks PB-01 to PB-05 include the notice step; no notice templates | Partly |
| Erase data once its purpose is served, unless the law needs it kept | s.8(7), Rule 8 | `RetentionService` deletes each kind of record on a schedule; closing an account wipes the person | Met |
| Tell the person at least 48 hours before erasing data on the fiduciary's own initiative | Rule 8 | Not built: FortPay never deletes an active account on its own yet | Gap (ISSUE-021) |
| Keep logs of processing for at least one year | Rule 8 | Audit trail kept 400 days; the database refuses to delete younger rows (V7) | Met |
| Publish a contact for privacy questions; handle grievances | s.8(9), s.8(10), s.13 | Not built | Gap |
| Right to access: a summary of the data and how it is processed | s.11 | `GET /api/me/export`: profile, balance, every transaction, top-ups, saved cards, drafts, devices, audit trail, the retention note | Met |
| Right to correction, completion, updating | s.12 | Name and email can't be changed yet (a new account is the workaround) | Gap |
| Right to erasure | s.12 | (pseudonymisation, see below) `POST /api/me/close`: needs the email typed again, the authenticator code if set, an empty wallet and no open top-up; wipes name, email, authenticator, cards, devices, drafts, sessions; keeps the ledger | Met |
| Answer a person's request within the time the Rules set (at most 90 days) | Rule 14 | Export and closure answer at once | Met |
| Children's data needs verifiable parental consent | s.9, Rule 10 | FortPay doesn't ask for age; a real wallet's KYC would | Gap |
| Significant Data Fiduciary duties (DPO, audits, impact assessment) | s.10 | Depends on government notification; a large wallet could be named one | N/A today |

## What erasure means for a payments company

The Act lets data be kept when another law requires it (s.8(7)). Money records are such a case: the Prevention of
Money Laundering Act requires transaction records to be kept for at least five years after the business relationship
ends. So FortPay's closure **wipes the person's identity but keeps the payments**. Strictly, that is pseudonymisation,
not anonymisation: the audit rows (user id, IP address) stay for up to 400 days, and transfer notes the customer wrote
stay in the append-only ledger, so the data can't yet be called anonymous:

- `users` row: email becomes `closed-<id>@closed.fortpay.invalid` (`.invalid` can never be a real mailbox), name
  becomes "Closed account", authenticator removed, account frozen for good (ops can't unfreeze it).
- Deleted at once: saved cards, known devices, assistant drafts, idempotency keys, every session.
- Kept: the ledger (the other customer's side of each payment must still add up: `LedgerAuditor` checks it in
  `PrivacyTest`), top-up records (they reconcile with the gateway), and audit rows (security, 400 days, then deleted
  by retention). Audit rows name the user by id; the one audit detail that mentions an email masks it (`EmailAddress.mask`).

The same email can register again afterwards and gets a new, empty account.

## Penalties (why this matters)

The Act's schedule sets fines of up to Rs 250 crore for failing to take reasonable security safeguards, and lower
caps for other failures. FortPay's controls are the same ones that keep those numbers away.
