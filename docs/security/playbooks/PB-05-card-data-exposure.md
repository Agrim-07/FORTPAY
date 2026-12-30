# PB-05: Card data where it shouldn't be

**Starts when:** the alert `FortPay refused a card number` fires often or from many addresses; someone finds a full
card number in a log, a database, a ticket or a backup; or a gateway or card network reports a suspected breach.
**Severity:** SEV-1 if a full card number was STORED anywhere FortPay controls (PCI DSS scope just grew); SEV-3 for
refusals alone (the control worked).
**Why it matters:** FortPay's whole PCI design is "no card data here". One stored number breaks that promise and,
in an append-only ledger, can't simply be deleted.

## 1. Detect and analyse

1. Refusals: Kibana `event.action:CARD_DATA_REFUSED`, split by `source.ip` and `fortpay.detail` (the path). One IP,
   many paths, many tries = someone testing stolen cards against the wrong API (card testing). Many IPs, one path
   (`/api/transfers`) = customers pasting cards into notes: a product problem, not an attack.
2. A number found stored: which system, since when, who can read it? Search the other places it could have gone
   (logs, Elasticsearch, backups, the SIEM's alert emails). The refusal path never logs the number, so a stored one
   came in some other way: find that way first.

## 2. Contain

1. Card testing: block the IP at the edge (WAF rule) and check the gateway's dashboard for the same IPs.
2. A stored number: restrict access to the place it sits; if it is in logs, rotate the log index and restrict the old
   one; never copy the number into the incident ticket (write its last four digits only).

## 3. Eradicate and recover

1. Delete it where deletion is possible (logs, Elasticsearch, tickets). In the ledger (append-only) a note can't be
   edited: write it down as an exception with your QSA, and fix the path that let it in.
2. Add a test for the path that let it in (like `CardDataTest`), so it can't happen again.
3. If card data may have left FortPay: tell the acquirer and the gateway (card network rules), and follow DPDP Rule 7
   for the affected customers (PB-01 step "notify").

## 4. Afterwards

Was it the filter's known gap (numbers that don't pass the Luhn check aren't refused, by design) or a new door
(a header, a file upload)? Update `CardDataFilter` or this playbook.
