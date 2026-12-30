# ======================================================================================================================
# DO NOT DEPLOY. FortPay part 6: the INSECURE baseline, written on purpose the way many first cloud setups look, so
# the scanners have something to find and the hardened version (../aws) has something to be compared with.
# Every mistake is numbered (M1 to M15) and fixed in ../aws; infra/README.md has the table "mistake -> fix -> file".
# A guard stops `terraform plan` unless you pass -var i_know_this_is_insecure=true, and even then it plans only.
# ======================================================================================================================
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

variable "i_know_this_is_insecure" {
  description = "Must be true to plan this file. It exists for scanning and teaching only."
  type        = bool
  default     = false

  validation {
    condition     = var.i_know_this_is_insecure
    error_message = "This is FortPay's deliberately insecure example. Use infra/terraform/aws instead."
  }
}

provider "aws" {
  region = "ap-south-1"
}

resource "aws_vpc" "main" {
  cidr_block = "10.40.0.0/16"
  # M1: no flow logs: after an incident nobody can tell which machine talked to which
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.40.0.0/24"
  map_public_ip_on_launch = true # M2: everything, database included, lives in ONE public subnet
}

resource "aws_security_group" "everything" {
  name        = "fortpay-all"
  description = "fortpay"
  vpc_id      = aws_vpc.main.id

  ingress { # M3: SSH open to the whole internet
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress { # M4: the database port open to the whole internet
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress { # M5: plain HTTP straight to the app, no TLS, no WAF
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "ledger" {
  identifier              = "fortpay"
  engine                  = "postgres"
  engine_version          = "16"
  instance_class          = "db.t4g.medium"
  allocated_storage       = 20
  username                = "fortpay"
  password                = "FortPay-Demo-Only-1" # M6: the password in the code (and in Git, and in the state file)
  publicly_accessible     = true                  # M7: a public address for the ledger
  storage_encrypted       = false                 # M8: data on disk unencrypted
  vpc_security_group_ids  = [aws_security_group.everything.id]
  skip_final_snapshot     = true # M9: no final backup, no deletion protection, no backups kept
  backup_retention_period = 0
}

resource "aws_s3_bucket" "statements" {
  bucket = "fortpay-statements-demo" # M10: customer statements in a bucket with no encryption, versioning or logs
}

resource "aws_s3_bucket_public_access_block" "statements" {
  bucket                  = aws_s3_bucket.statements.id
  block_public_acls       = false # M11: public access allowed
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_iam_role" "app" {
  name = "fortpay-app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "app" {
  name = "everything"
  role = aws_iam_role.app.id
  policy = jsonencode({ # M12: the app may do anything to anything in the account
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_instance" "app" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.small"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.everything.id]
  associate_public_ip_address = true
  # M13: instance metadata v1 (no token): an SSRF bug in the app can read the role's AWS keys
  metadata_options {
    http_tokens = "optional"
  }
  user_data = <<-EOT
    #!/bin/bash
    export FORTPAY_JWT_KEY=ZmFrZS1kZW1vLWtleS1ub3QtYS1yZWFsLXNlY3JldA==
  EOT
  # M14: a secret in user data: anyone who can read the instance's settings can read the key
}
# M15 (by absence): no CloudTrail, no GuardDuty, no KMS keys, no WAF, no load balancer.
