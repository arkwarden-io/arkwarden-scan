# Known-good Terraform across AWS, Azure and Google Cloud, authored as the CLEAN
# side of the eval: precision is measured here, where there is nothing to find.
# Every resource is written to the guidance the scanners check (encryption with a
# customer-managed key, no public access, restricted ingress, key rotation, logging).
# A high or critical finding on this file is a false positive, and the gate must pass.
# `terraform validate` has to pass: a tree that does not validate is never scanned
# by the security rules.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-2"
}

provider "azurerm" {
  features {}
}

provider "google" {
  project = "iw-eval-good"
  region  = "europe-west2"
}

# --- AWS ---------------------------------------------------------------------

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "data" {
  description             = "eval: data key"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_s3_bucket" "logs" {
  bucket = "iw-eval-good-logs"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "iw-eval-good-data"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "data" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "data/"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_default_security_group" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_security_group" "app" {
  name        = "iw-eval-good-app"
  description = "eval: application tier, HTTPS from inside the VPC only"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "https from the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.main.cidr_block]
  }

  egress {
    description = "https to the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
}

resource "aws_db_instance" "main" {
  identifier                          = "iw-eval-good-db"
  allocated_storage                   = 20
  engine                              = "postgres"
  instance_class                      = "db.t3.micro"
  username                            = "evaladmin"
  manage_master_user_password         = true
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.data.arn
  publicly_accessible                 = false
  backup_retention_period             = 7
  multi_az                            = true
  deletion_protection                 = true
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.data.arn
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  copy_tags_to_snapshot               = true
  vpc_security_group_ids              = [aws_security_group.app.id]
  skip_final_snapshot                 = true
}

resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-2a"
  size              = 8
  encrypted         = true
  kms_key_id        = aws_kms_key.data.arn
}

# --- Azure -------------------------------------------------------------------

resource "azurerm_resource_group" "eval" {
  name     = "iw-eval-good-rg"
  location = "uksouth"
}

resource "azurerm_storage_account" "secure" {
  name                            = "iwevalgoodsecure"
  resource_group_name             = azurerm_resource_group.eval.name
  location                        = azurerm_resource_group.eval.location
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  enable_https_traffic_only       = true
  public_network_access_enabled   = false
  shared_access_key_enabled       = false

  blob_properties {
    delete_retention_policy {
      days = 7
    }
  }

  queue_properties {
    logging {
      delete                = true
      read                  = true
      write                 = true
      version               = "1.0"
      retention_policy_days = 10
    }
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices", "Logging", "Metrics"]
  }
}

resource "azurerm_storage_container" "private" {
  name                  = "private"
  storage_account_name  = azurerm_storage_account.secure.name
  container_access_type = "private"
}

resource "azurerm_network_security_group" "eval" {
  name                = "iw-eval-good-nsg"
  location            = azurerm_resource_group.eval.location
  resource_group_name = azurerm_resource_group.eval.name

  security_rule {
    name                       = "allow-https-from-vnet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.0.0.0/16"
    destination_address_prefix = "*"
  }
}

# --- Google Cloud ------------------------------------------------------------

resource "google_kms_key_ring" "eval" {
  name     = "iw-eval-good"
  location = "europe-west2"
}

resource "google_kms_crypto_key" "data" {
  name            = "data"
  key_ring        = google_kms_key_ring.eval.id
  rotation_period = "7776000s"

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_storage_bucket" "data" {
  name                        = "iw-eval-good-data"
  location                    = "EUROPE-WEST2"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.data.id
  }

  logging {
    log_bucket = "iw-eval-good-logs"
  }
}

resource "google_compute_network" "eval" {
  name                    = "iw-eval-good"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "https_internal" {
  name      = "iw-eval-good-https-internal"
  network   = google_compute_network.eval.name
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  source_ranges = ["10.0.0.0/16"]
}
