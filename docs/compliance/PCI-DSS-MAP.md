# PCI DSS v4.0.1 map (part 8)

PCI DSS (Payment Card Industry Data Security Standard) is the card networks' security standard for anyone who
**stores, processes or transmits** card numbers (PANs, "account data"). Version 4.0.1 (June 2024) is current; its
"future-dated" requirements became mandatory on 31 March 2025.

## 1. The design decision: keep FortPay out of scope

The cheapest PCI requirement to meet is the one that doesn't apply. FortPay never sees a card number:

- **Top-ups** send the customer to the gateway's own checkout (Razorpay Checkout, Stripe's hosted page or Stripe.js
  fields in an iframe). The card goes from the customer's browser straight to the gateway.
- **Saved cards** (part 8) are the gateway's tokens (`pm_...`). FortPay keeps the token (encrypted), the brand, the
  last four digits and the expiry: what PCI DSS 3.4.1 and RBI's card-on-file rules allow a merchant to show.
- **Everything else** is guarded: `CardDataFilter` refuses any API request whose body or query holds a
  Luhn-valid 13 to 19 digit number (a customer pasting a card into a transfer note or the assistant). Without it, one
  such note would sit in the append-only ledger forever and bring the database into scope.

With card data fully outsourced to a PCI DSS compliant gateway, a merchant usually validates with **SAQ A**, the
shortest self-assessment questionnaire. Since the January 2025 SAQ A, the merchant must also confirm that its site
"is not susceptible to attacks from scripts that could affect the merchant's e-commerce system(s)" (requirements
6.4.3 and 11.6.1 moved out of SAQ A into that eligibility check). FortPay has no web front end yet, so that check is
open (row 6.4.3 below). Which questionnaire applies is the acquirer's decision, not FortPay's.

## 2. The 12 requirements

Status: **Met** (code + evidence here), **Partly**, **Gap** (needed before launch), **N/A** (no card data stored, or
handled by the cloud provider or gateway; see the shared responsibility row in the last section).

| # | Requirement (v4.0.1 title) | FortPay | Evidence | Status |
|---|----------------------------|---------|----------|--------|
| 1 | Install and maintain network security controls | Private subnets, security groups by reference, only the load balancer is public; locally the app's port is unpublished behind the edge | `infra/terraform/aws/network.tf`, Terraform test `only_the_load_balancer_faces_the_internet`, `docker-compose.edge.yml` | Met (in code; not deployed) |
| 2 | Apply secure configurations to all system components | Containers run as non-root (uid 10001), read-only file systems in ECS, no default passwords (`ProdSafetyCheck` refuses dev keys) | Dockerfiles, `ecs.tf`, Checkov 0 failed, `ProdSafetyCheckTest` | Met |
| 3 | Protect stored account data | **No PAN or security code is ever stored** (3.3.1, 3.5.1): refused at the door, masked in logs (3.4.1), tokens only; retention schedule (3.2.1) | `CardDataFilter`, `CardNumbers`, V7 CHECKs on `saved_cards`, `RetentionService`, `DATA-INVENTORY.md` | Met (by keeping card data out) |
| 4 | Protect cardholder data with strong cryptography during transmission | TLS 1.2/1.3 only at the edge, HSTS; HTTPS to the gateways; DB connection encrypted | `edge/results/transport.json`, `edge.tf` (TLS policy) | Partly: DB certificate not verified (ISSUE-016) |
| 5 | Protect all systems and networks from malicious software | Minimal images, image scanning; GuardDuty in AWS | Trivy, `logging.tf` | Partly (no runtime malware scanning on hosts: Fargate is the cloud's side) |
| 6 | Develop and maintain secure systems and software | Threat model, code review, SAST/SCA/IaC scans in CI (6.2.4, 6.3.1), WAF in front of the public app (6.4.2), pentest fixes | `docs/security/`, `.github/workflows`, `edge/`, `PENTEST-REPORT.md` | Met for the API; **6.4.3 (payment page scripts) Gap**: no web page exists yet; when one does, it needs a script inventory, integrity checks and a Content-Security-Policy |
| 7 | Restrict access by business need to know | Roles CUSTOMER, SUPPORT, ADMIN; ops API needs the role and an authenticator session; app task role has no AWS permissions | `OpsController`, `iam.tf`, Terraform test `least_privilege` | Met |
| 8 | Identify users and authenticate access | One-time email codes, TOTP authenticator, refresh-token rotation with reuse detection; MFA for every ops action (8.4.2) | `auth/*`, `OpsAccessTest` | Met for FortPay's users; AWS console MFA is the operator's side |
| 9 | Restrict physical access to cardholder data | No card data, no own hardware | AWS data centres (AWS's PCI attestation) | N/A |
| 10 | Log and monitor all access | Audit trail of every security event (10.2.1), append-only by trigger, kept 400 days (10.5.1: 12 months, 3 immediately available), automated review by Sigma rules (10.4.1.1), CloudTrail with log validation (10.3.2) | `audit/*`, V1/V7 triggers, `siem/`, `logging.tf` | Met (locally; the SIEM's own security is ISSUE-014) |
| 11 | Test security of systems and networks regularly | Pentest of the API (11.4), regression after each part, ZAP scan, WAF corpus; red team of the assistant | `pentest/`, `edge/results/`, `ai-redteam/` | Partly: no ASV quarterly external scan (11.3.2) or internal scans on a live network; **11.6.1 Gap** with 6.4.3 |
| 12 | Support information security with policies and programs | Incident response playbooks PB-01 to PB-05 and a tabletop (12.10); gateways listed as third-party service providers (12.8) | `docs/security/playbooks/` | Partly: no written security policy, training or risk assessment, no signed service-provider agreements |

## 3. Shared responsibility

| Who | Is responsible for |
|-----|--------------------|
| Razorpay / Stripe (PCI DSS Level 1 service providers) | the card form, card storage, tokens, authorisation with the card networks |
| AWS | the data centres, hardware, the hypervisor under Fargate, RDS and ElastiCache patching |
| FortPay | its code, configuration, IAM, keys, logs, incident response, and keeping card data out |

PCI DSS 12.8.4 asks the merchant to check each service provider's PCI status at least once a year (their
Attestation of Compliance). That is a yearly task for a real launch.

## 4. What was not done

No QSA, no SAQ actually filled in, no ASV scan, nothing deployed. Every "Met" above means "the code and a test exist
in this repository", not "an assessor agreed".
