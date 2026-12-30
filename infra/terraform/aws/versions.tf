# FortPay part 6, Module 6: the AWS setup for FortPay as code. NOTHING here has been applied: it is planned, scanned
# (Checkov, Trivy) and tested (`terraform test` with a mocked AWS provider) only. See infra/README.md.
terraform {
  required_version = ">= 1.11" # write-only arguments (*_wo) and ephemeral resources keep secrets out of the state file

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }

  # A real team keeps the state in S3 with locking, encrypted with KMS (state can hold resource ids and settings).
  # backend "s3" { bucket = "fortpay-tfstate" key = "prod/terraform.tfstate" region = "ap-south-1"
  #                use_lockfile = true encrypt = true kms_key_id = "alias/fortpay-tfstate" }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project    = "fortpay"
      Owner      = var.owner
      ManagedBy  = "terraform"
      DataClass  = "payments" # tells every reviewer and every cost report this stack holds money data
      Repository = "1.1-FortPay"
    }
  }
}
