# Deliberately insecure Terraform for Google Cloud and Azure, authored as EVAL
# GROUND TRUTH beside terraform-critical-multicloud (which holds AWS and Azure
# only): every defect is declared in `expected.json` by canonical taxonomy class.
# Resources are kept minimal and valid, because `terraform validate` must pass or
# the scanners never reach the security rules.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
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

provider "azurerm" {
  features {}
}

provider "google" {
  project = "iw-eval-bad"
  region  = "europe-west2"
}

# --- gcp-storage-public-access + gcp-storage-uniform-access -------------------
# A bucket every internet user can read, with per-object ACLs still allowed.
resource "google_storage_bucket" "public" {
  name                        = "iw-eval-bad-public"
  location                    = "EUROPE-WEST2"
  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "all_users" {
  bucket = google_storage_bucket.public.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# --- gcp-firewall-ssh-from-internet --------------------------------------------
resource "google_compute_network" "eval" {
  name                    = "iw-eval-bad"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "ssh_from_anywhere" {
  name    = "iw-eval-bad-ssh"
  network = google_compute_network.eval.name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}

# --- gcp-sql-public-access + gcp-sql-require-ssl --------------------------------
# A public IP, the whole internet authorised, and no TLS requirement.
resource "google_sql_database_instance" "public" {
  name                = "iw-eval-bad-sql"
  database_version    = "POSTGRES_15"
  region              = "europe-west2"
  deletion_protection = false

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"

      authorized_networks {
        name  = "everyone"
        value = "0.0.0.0/0"
      }
    }
  }
}

# --- gcp-kms-key-rotation --------------------------------------------------------
# No rotation_period: the key is never rotated.
resource "google_kms_key_ring" "eval" {
  name     = "iw-eval-bad"
  location = "europe-west2"
}

resource "google_kms_crypto_key" "never_rotated" {
  name     = "never-rotated"
  key_ring = google_kms_key_ring.eval.id
}

# --- azure-storage-https ----------------------------------------------------------
resource "azurerm_resource_group" "eval" {
  name     = "iw-eval-bad-rg"
  location = "uksouth"
}

resource "azurerm_storage_account" "http" {
  name                      = "iwevalbadhttp"
  resource_group_name       = azurerm_resource_group.eval.name
  location                  = azurerm_resource_group.eval.location
  account_tier              = "Standard"
  account_replication_type  = "LRS"
  enable_https_traffic_only = false
}

# --- azure-sql-public-network-access + azure-sql-firewall-open --------------------
resource "azurerm_mssql_server" "public" {
  name                          = "iw-eval-bad-sql"
  resource_group_name           = azurerm_resource_group.eval.name
  location                      = azurerm_resource_group.eval.location
  version                       = "12.0"
  administrator_login           = "evaladmin"
  administrator_login_password  = "change-me-in-real-life-9!"
  public_network_access_enabled = true
}

resource "azurerm_mssql_firewall_rule" "open" {
  name             = "allow-all"
  server_id        = azurerm_mssql_server.public.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}

# --- azure-nsg-rdp-from-internet -----------------------------------------------------
resource "azurerm_network_security_group" "rdp" {
  name                = "iw-eval-bad-rdp"
  location            = azurerm_resource_group.eval.location
  resource_group_name = azurerm_resource_group.eval.name

  security_rule {
    name                       = "allow-rdp-from-internet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
