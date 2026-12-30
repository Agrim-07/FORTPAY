# compliance/ (part 8)

`live_check.py` checks the part-8 controls against the running app over HTTP, the way a customer's app would call
it: a card number in a note is refused and not logged, a saved card is a token that pays a top-up, the data export
works, closing is refused with money left, and closing ends every session and blocks payments to the account.

```
docker compose up -d --build --wait
python compliance/live_check.py
```

Results from the build machine: `results/live-check.json` (7 of 7 passed, 29 Dec 2026). The maps themselves
(PCI DSS, DPDP, data inventory) are in `docs/compliance/`.
