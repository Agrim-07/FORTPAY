# `terraform test` for the hardened AWS setup, with a MOCKED AWS provider: Terraform builds the whole plan and a fake
# apply (made-up ids and ARNs) without an AWS account, then these assertions check the security properties.
# What this proves: the configuration says what we claim. What it can't prove: that AWS behaves as documented
# (only a real deployment and a tool like Prowler can check the live account).

mock_provider "aws" {
  override_data {
    target = data.aws_availability_zones.available
    values = { names = ["ap-south-1a", "ap-south-1b", "ap-south-1c"] }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "ap-south-1" }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws" }
  }
  # Real-looking ARNs: the AWS provider checks the format of every ARN it is given, and the mock's random strings
  # would fail that check. (The tests compare references, so one ARN per type is enough, except the two KMS keys: see below.)
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-south-1:111122223333:key/00000000-0000-0000-0000-000000000001" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:ap-south-1:111122223333:log-group:mocked" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mocked" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/app/fortpay-api/0123456789abcdef" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:targetgroup/fortpay-app/0123456789abcdef" }
  }
  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:ap-south-1:111122223333:regional/webacl/fortpay-api/00000000-0000-0000-0000-000000000002" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:ap-south-1:111122223333:secret:fortpay-mocked" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::fortpay-mocked" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = { arn = "arn:aws:ecr:ap-south-1:111122223333:repository/fortpay/mocked" }
  }
  # A made-up 64-character token, so Redis's own check on the token's length and characters runs as it would for real.
  mock_ephemeral "aws_secretsmanager_random_password" {
    defaults = {
      random_password = "MockedTokenOnlyForTerraformTestMockedTokenOnlyForTerraformTest00"
    }
  }
  mock_resource "aws_db_instance" {
    defaults = {
      endpoint           = "fortpay.abc123.ap-south-1.rds.amazonaws.com:5432"
      master_user_secret = [{ secret_arn = "arn:aws:secretsmanager:ap-south-1:111122223333:secret:rds-db-credentials-abc", kms_key_id = "k", secret_status = "active" }]
    }
  }
}

# The two keys must differ, or "this log group uses the LOGS key" could pass with the data key.
override_resource {
  target = aws_kms_key.logs
  values = { arn = "arn:aws:kms:ap-south-1:111122223333:key/00000000-0000-0000-0000-00000000000f" }
}

variables {
  certificate_arn = "arn:aws:acm:ap-south-1:111122223333:certificate/00000000-0000-0000-0000-000000000000"
  app_image       = "111122223333.dkr.ecr.ap-south-1.amazonaws.com/fortpay/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  model_image     = "111122223333.dkr.ecr.ap-south-1.amazonaws.com/fortpay/risk-model@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}

run "database_is_private_encrypted_and_kept" {
  command = apply

  assert {
    condition     = aws_db_instance.main.publicly_accessible == false
    error_message = "PostgreSQL must not get a public address."
  }
  assert {
    condition     = aws_db_instance.main.storage_encrypted && aws_db_instance.main.kms_key_id == aws_kms_key.data.arn
    error_message = "PostgreSQL must be encrypted with our own data key."
  }
  assert {
    condition     = aws_db_instance.main.deletion_protection && aws_db_instance.main.multi_az && aws_db_instance.main.backup_retention_period >= 7
    error_message = "The ledger needs deletion protection, a standby in a second AZ and at least a week of backups."
  }
  assert {
    condition     = aws_db_instance.main.manage_master_user_password == true
    error_message = "The database password must be created by RDS in Secrets Manager, never by Terraform."
  }
  assert {
    condition     = anytrue([for p in aws_db_parameter_group.postgres.parameter : p.name == "rds.force_ssl" && p.value == "1"])
    error_message = "PostgreSQL must refuse connections without TLS."
  }
}

run "only_the_load_balancer_faces_the_internet" {
  command = apply

  assert {
    condition     = alltrue([for s in concat(aws_subnet.app, aws_subnet.data, aws_subnet.public) : s.map_public_ip_on_launch == false])
    error_message = "No subnet may hand out public IPs automatically."
  }
  assert {
    condition     = length(aws_route_table.data.route) == 0
    error_message = "The data subnets must have no route out of the VPC."
  }
  assert {
    condition     = aws_ecs_service.app.network_configuration[0].assign_public_ip == false
    error_message = "App tasks must not get public IPs."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.db_from_app.referenced_security_group_id == aws_security_group.app.id
    error_message = "Only the app's security group may reach PostgreSQL."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.redis_from_app.referenced_security_group_id == aws_security_group.app.id
    error_message = "Only the app's security group may reach Redis."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.app_from_alb.referenced_security_group_id == aws_security_group.alb.id
    error_message = "Only the load balancer may reach the app."
  }
  assert {
    condition     = length(aws_default_security_group.locked.ingress) == 0 && length(aws_default_security_group.locked.egress) == 0
    error_message = "The VPC's default security group must allow nothing."
  }
}

run "https_only_behind_a_waf" {
  command = apply

  assert {
    condition     = aws_lb_listener.http_redirect.default_action[0].type == "redirect" && aws_lb_listener.http_redirect.default_action[0].redirect[0].protocol == "HTTPS"
    error_message = "Port 80 may only redirect to HTTPS."
  }
  assert {
    condition     = startswith(aws_lb_listener.https.ssl_policy, "ELBSecurityPolicy-TLS13-1-2")
    error_message = "HTTPS must allow TLS 1.2 and 1.3 only."
  }
  assert {
    condition     = aws_lb.api.drop_invalid_header_fields && aws_lb.api.desync_mitigation_mode == "strictest"
    error_message = "The load balancer must drop malformed headers and refuse ambiguous requests."
  }
  assert {
    condition     = aws_wafv2_web_acl_association.api.resource_arn == aws_lb.api.arn
    error_message = "The WAF must sit in front of the load balancer."
  }
  assert {
    condition     = length([for r in aws_wafv2_web_acl.api.rule : r if r.name == "AWSManagedRulesKnownBadInputsRuleSet"]) == 1
    error_message = "The WAF must include the known-bad-inputs rules (Log4Shell)."
  }
}

run "every_secret_and_log_is_encrypted_with_our_keys" {
  command = apply

  assert {
    condition     = aws_kms_key.data.enable_key_rotation && aws_kms_key.logs.enable_key_rotation
    error_message = "Both KMS keys must rotate yearly."
  }
  assert {
    condition     = alltrue([for s in aws_secretsmanager_secret.app : s.kms_key_id == aws_kms_key.data.arn])
    error_message = "Every app secret must use the data key."
  }
  assert {
    condition = alltrue([for g in [aws_cloudwatch_log_group.app, aws_cloudwatch_log_group.flow, aws_cloudwatch_log_group.waf, aws_cloudwatch_log_group.trail, aws_cloudwatch_log_group.redis] :
    g.kms_key_id == aws_kms_key.logs.arn && g.retention_in_days >= 365])
    error_message = "Every log group must use the logs key and keep a year (PCI DSS 10.5.1)."
  }
  assert {
    condition     = aws_elasticache_replication_group.rate_limits.transit_encryption_enabled && aws_elasticache_replication_group.rate_limits.at_rest_encryption_enabled
    error_message = "Redis must be encrypted in transit and at rest."
  }
}

run "the_audit_trail_covers_every_region_and_cannot_be_edited_quietly" {
  command = apply

  assert {
    condition     = aws_cloudtrail.main.is_multi_region_trail && aws_cloudtrail.main.enable_log_file_validation
    error_message = "CloudTrail must cover every region and sign its log files."
  }
  assert {
    condition = alltrue([for b in [aws_s3_bucket_public_access_block.trail, aws_s3_bucket_public_access_block.alb_logs] :
    b.block_public_acls && b.block_public_policy && b.ignore_public_acls && b.restrict_public_buckets])
    error_message = "Log buckets must never be public."
  }
  assert {
    condition     = strcontains(aws_s3_bucket_policy.trail.policy, "aws:SecureTransport")
    error_message = "The trail bucket must refuse plain HTTP."
  }
  assert {
    condition     = aws_guardduty_detector.main.enable
    error_message = "GuardDuty must be on."
  }
}

run "least_privilege" {
  command = apply

  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.execution.policy).Statement :
    !contains(flatten([s.Action]), "*") && !anytrue([for a in flatten([s.Action]) : endswith(a, ":*")])])
    error_message = "No IAM statement may allow every action of a service."
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.execution.policy).Statement :
    s.Resource != "*" || s.Action == "ecr:GetAuthorizationToken"])
    error_message = "Only the ECR login action (which has no resource level) may use Resource \"*\"."
  }
  assert {
    condition = alltrue([for c in jsondecode(aws_ecs_task_definition.app.container_definitions) :
    c.readonlyRootFilesystem && !c.privileged && c.user != "0" && c.user != "root"])
    error_message = "Containers must be read-only, unprivileged and non-root."
  }
  assert {
    condition = length([for s in jsondecode(aws_iam_role_policy.execution.policy).Statement :
    s if s.Action == "secretsmanager:GetSecretValue" && length(s.Resource) == length(aws_secretsmanager_secret.app) + 2]) == 1
    error_message = "The start-up role must still read exactly FortPay's secrets (app keys, Redis token, RDS password)."
  }
  assert {
    condition     = aws_ecs_service.app.enable_execute_command == false
    error_message = "Nobody gets a shell inside a payment task."
  }
}

run "an_image_tag_instead_of_a_digest_is_refused" {
  command = plan
  variables {
    app_image = "111122223333.dkr.ecr.ap-south-1.amazonaws.com/fortpay/app:latest"
  }
  expect_failures = [var.app_image]
}

run "a_single_task_is_refused" {
  command = plan
  variables {
    app_count = 1
  }
  expect_failures = [var.app_count]
}
