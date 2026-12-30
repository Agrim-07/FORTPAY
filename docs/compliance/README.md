# FortPay compliance (part 8, Module 8)

Compliance is security written as obligations: someone outside the team (a card network, a regulator, an auditor)
says what must be true, and you show the evidence. This folder maps FortPay's code to three sets of rules that a
real Indian wallet would face. **FortPay is a learning project: nothing here is a certification or legal advice.**

| File | What it answers |
|------|-----------------|
| [PCI-DSS-MAP.md](PCI-DSS-MAP.md) | Which of the 12 PCI DSS v4.0.1 requirements apply, how FortPay keeps card data out of its own systems, and the evidence for each |
| [DPDP-MAP.md](DPDP-MAP.md) | India's Digital Personal Data Protection Act 2023 and Rules 2025: notice, consent, access, erasure, retention, breach notice |
| [DATA-INVENTORY.md](DATA-INVENTORY.md) | Every kind of personal data FortPay stores, why, where, and for how long (the retention schedule `RetentionService` enforces) |

The code behind it (all part 8):

| Control | Code | Test |
|---------|------|------|
| No card number gets in | `config/CardDataFilter`, `common/CardNumbers` (Luhn) | `CardDataTest`, `CardNumbersTest` |
| No card number in the logs | `AuditLog.clean` masks anything card-like | `CardNumbersTest.masksAllButTheLastFourDigits` |
| Saved cards are gateway tokens | `card/*` (Strategy per gateway; token encrypted with AES-GCM) | `SavedCardsTest`, `StripeMockContractTest` |
| Delete what isn't needed | `retention/RetentionService` + daily `RetentionJob`; V7 trigger guards audit rows under 400 days | `RetentionTest` |
| Right to access | `GET /api/me/export` (`privacy/DataExportService`) | `PrivacyTest` |
| Right to erasure | `POST /api/me/close` (`privacy/AccountClosureService`, `ClosureChecks`) | `PrivacyTest` |
| Detect card data arriving | `siem/rules/fortpay_card_data_refused.yml`, playbook PB-05 | alerter tests |

RBI rules that shape the design (not mapped line by line here): card-on-file tokenisation (since 1 October 2022 a
merchant or payment aggregator may not store card numbers, only network or gateway tokens and the last four digits
for the customer to recognise the card); storage of payment system data in India (the Terraform uses ap-south-1,
Mumbai); and the PPI (wallet) master directions, which add KYC, wallet limits and grievance redressal that FortPay
doesn't model.
