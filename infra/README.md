# FortPay in the cloud (part 6, Module 6)

Two Terraform folders describe FortPay on AWS. **Nothing has been deployed.** Both were planned, scanned and
tested on the build machine with a mocked AWS provider, because there is no AWS account behind this project (and a
real one bills by the hour: NAT gateways, a Multi-AZ database and a load balancer cost money even with no traffic).

| Folder | What it is |
|--------|------------|
| `terraform/insecure/` | **DO NOT DEPLOY.** The setup many first cloud projects end up with, mistakes numbered M1 to M15. A guard variable makes `terraform plan` refuse to run. It exists to be scanned and compared. |
| `terraform/aws/` | The hardened setup: network, edge, ECS Fargate, PostgreSQL, Redis, keys, secrets, logs. |
| `terraform/aws/tests/` | `terraform test` with a mocked AWS provider: 8 runs, 30 assertions on the security properties plus 2 inputs that must be refused. |

## Architecture (terraform/aws)

```
internet ──443──> AWS WAF ──> ALB (public subnets, HTTPS only; port 80 = redirect)
                                 │ 8080, security group to security group
                                 v
                  ECS Fargate tasks (app subnets, no public IPs): app + risk-model sidecar
                     │ 5432 TLS            │ 6379 TLS + AUTH          │ 443 out via NAT (gateways, SMTP)
                     v                     v
              RDS PostgreSQL         ElastiCache Redis           (data subnets: no route to the internet)
              Multi-AZ, KMS          2 nodes, KMS
Logs: CloudTrail (all regions, signed) + VPC flow logs + WAF + ALB + app -> KMS-encrypted, kept 400 days. GuardDuty on.
```

## Mistake -> fix

| # | Insecure (`terraform/insecure/main.tf`) | Hardened (`terraform/aws/`) |
|---|------------------------------------------|----------------------------|
| M1 | no VPC flow logs | `aws_flow_log.vpc` to an encrypted log group (`network.tf`) |
| M2 | one public subnet for everything | public / app / data subnets in 2 AZs; data subnets have no internet route (`network.tf`) |
| M3 | SSH open to 0.0.0.0/0 | no SSH at all: Fargate has no servers to log in to; `enable_execute_command = false` (`ecs.tf`) |
| M4 | database port open to the internet | DB security group admits only the app's security group (`network.tf`) |
| M5 | plain HTTP straight to the app | ALB with TLS 1.2/1.3 only, port 80 redirects, WAF in front (`edge.tf`) |
| M6 | database password in the code | `manage_master_user_password`: RDS creates it in Secrets Manager (`data.tf`) |
| M7 | publicly accessible database | `publicly_accessible = false`, data subnets (`data.tf`) |
| M8 | unencrypted storage | KMS everywhere: RDS, Redis, Secrets Manager, ECR, logs, trail (`kms.tf`) |
| M9 | no backups, no deletion protection | 14 days of backups, final snapshot, deletion protection, Multi-AZ (`data.tf`) |
| M10 | bucket without encryption, versioning or logs | KMS or SSE-S3, versioning, access logs, lifecycle (`logging.tf`) |
| M11 | public access allowed on the bucket | all four public-access blocks on, ACLs off, HTTPS-only bucket policies (`logging.tf`) |
| M12 | IAM `Action: *` on `Resource: *` | start-up role reads only FortPay's own images and secrets; the running app's role has no permissions (`iam.tf`) |
| M13 | instance metadata v1 (SSRF steals keys) | no EC2 instances; Fargate task credentials, and the task role can do nothing anyway |
| M14 | a secret in user data | secrets injected from Secrets Manager at start; app keys never pass through Terraform (`secrets.tf`) |
| M15 | no CloudTrail, GuardDuty, KMS, WAF | multi-region trail with signed digests, GuardDuty, 2 KMS keys, AWS WAF with 5 managed rule groups + a login rate rule |

## Results (29 Dec 2026, build machine)

| Check | insecure | aws (hardened) |
|-------|----------|----------------|
| `terraform validate` | valid | valid |
| `terraform test` (mocked AWS) | — | **8 runs passed** (and 2 planted mistakes, a public DB and a log group on the wrong key, each made a run fail) |
| Checkov 3.4.18 (terraform) | 18 passed, **45 failed** | 238 passed, **0 failed**, 21 skipped (each with its reason on the line) |
| Trivy 0.77 config | **23 findings** (1 critical, 11 high, 5 medium, 6 low) | **0 findings** (4 ignored, each with its reason on the line) |

The skips are listed with reasons in the code (`#checkov:skip=` and `# trivy:ignore:` comments). The main ones:
the ALB must be public; ALB access logs can only use S3-managed keys (an AWS limit); the HTTP listener only redirects;
the app needs HTTPS out to the payment gateways (ISSUE-017); Checkov can't see the write-only Redis token.

## How secrets stay out of Terraform's state

Terraform writes everything it creates into a state file, so a password Terraform generates is a password anyone with
the state can read. Here:
- RDS creates and rotates its own password (`manage_master_user_password`).
- The Redis AUTH token comes from an **ephemeral** resource and goes only into **write-only** arguments
  (`auth_token_wo`, `secret_string_wo`): Terraform 1.11+ never stores either.
- FortPay's own keys are created as empty secrets; an operator fills them once with
  `aws secretsmanager put-secret-value --secret-id fortpay/jwt-key --secret-string "$(openssl rand -base64 32)"`.

## Run the checks yourself

```bash
cd infra/terraform/aws
terraform init -backend=false && terraform validate && terraform test      # no AWS account needed
docker run --rm -v "$PWD:/tf" bridgecrew/checkov:3.4.18 -d /tf --framework terraform --compact --quiet
docker run --rm -v "$PWD:/tf" aquasec/trivy:0.77.0 config /tf
```

## What was NOT done (honest list)

- Nothing was applied to AWS, so nothing was checked on a live account: no Prowler or AWS Security Hub run, no
  SSL Labs grade, no real WAF traffic. `terraform test` proves the configuration says the right things; only a real
  deployment proves AWS does them.
- `terraform plan` against real AWS (needs credentials). The tests use Terraform's mocked provider instead.
- The Terraform providers came from releases.hashicorp.com through a local mirror (the Terraform Registry was
  blocked on the build machine); the lock file pins the same version CI downloads.
- ISSUE-016 (the app doesn't verify the database's certificate) and ISSUE-017 (HTTPS out to anywhere) are open.
