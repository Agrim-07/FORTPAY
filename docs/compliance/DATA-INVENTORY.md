# Data inventory and retention schedule (part 8)

What FortPay stores about people, why, and how long. `RetentionService` (daily, `fortpay.retention.*`) enforces the
"deleted after" column; the ledger column says "never" because it is append-only by design and by law.

| Data | Table | Personal data in it | Why | Kept | Deleted by |
|------|-------|---------------------|-----|------|------------|
| Account | `users` | email, display name, encrypted authenticator secret, role | log in, pay by email | while the account is open | closing the account wipes it (row kept, anonymised) |
| Email login codes | `otp_challenges` | email, HMAC of the code | log in | 1 day after expiry | retention |
| MFA challenges | `mfa_challenges` | user id, token hash | log in with an authenticator | 1 day after expiry | retention |
| Sessions | `refresh_tokens` | user id, token hash | stay logged in | 30 days after expiry or revocation | retention; closure revokes all |
| Ledger | `journal_entries`, `postings`, `accounts` | who paid whom, amounts, notes | the money itself; PMLA | never (5+ years after closure is the legal minimum) | nobody (triggers refuse UPDATE and DELETE) |
| Top-ups | `payment_intents` | user id, amount, gateway order id | reconcile with the gateway | never (money record) | nobody |
| Webhook ids | `webhook_events` | none | refuse replayed gateway events | 90 days | retention |
| Retry keys | `idempotency_keys` | user id, the stored answer | safe retries | 30 days | retention; closure deletes |
| Known devices | `known_devices` | user id, SHA-256 of the device id | fraud engine (part 5) | 400 days after last payment | retention; closure deletes |
| Assistant drafts | `assistant_drafts` | recipient email, amount, note | payments the assistant prepared (part 7) | 30 days | retention; closure deletes |
| Saved cards | `saved_cards` | gateway token (encrypted), brand, last 4 digits, expiry | pay without retyping a card | until removed | the customer; closure deletes |
| Audit trail | `audit_events` | user id, IP address, event | security, PCI DSS 10, DPDP Rule 8 | 400 days | retention (the database refuses younger deletes) |
| Audit log file | `logs/audit.json` -> Elasticsearch | the same as the audit trail, plus city from the IP | the SIEM (part 4) | set in the SIEM (ILM), not here | Elasticsearch index lifecycle (not configured locally) |
| Assistant questions | not stored | the question passes through the model and is not saved | answer it | 0 | n/a |
| Card numbers | **nowhere** | refused at the door (`CardDataFilter`) | | 0 | n/a |

Where it lives: PostgreSQL (RDS in ap-south-1, encrypted with FortPay's KMS key, in the Terraform), the log files and
the SIEM. Who sees it: the customer (their own), SUPPORT and ADMIN through the ops API (audit trail, account status),
nobody else. Ops reads are not audited yet (only ops changes are): a gap for a real launch (PCI DSS 10.2.1.1, ISSUE-021).
