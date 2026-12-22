# -----------------------------------------------------------------------------
# Bootstrap: the place where Terraform keeps its memory (the "state").
#
# Terraform records everything it created in a state file. Keeping that file on
# a laptop is risky (lost laptop = lost track of the cloud; the file can hold
# secrets). So the lab's state lives in an Azure Storage account built here.
#
# This small bootstrap has its own state, kept locally and never committed
# (chicken-and-egg: the state storage can't store its own state before it
# exists). It is created once and changes almost never.
# -----------------------------------------------------------------------------

terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "azurerm" {
  features {}
  # Providers are registered by scripts/01-register-providers.ps1 (short list only).
  resource_provider_registrations = "none"
  # The state account has shared keys turned off, so Terraform must use Entra ID.
  storage_use_azuread = true
}

variable "location" {
  type    = string
  default = "francecentral"
}

data "azurerm_client_config" "me" {}

resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

locals {
  tags = {
    project = "azure-cloud-security-lab"
    purpose = "terraform-state"
    managed = "terraform-bootstrap"
  }
}

resource "azurerm_resource_group" "state" {
  name     = "rg-asl-tfstate"
  location = var.location
  tags     = local.tags
}

resource "azurerm_storage_account" "state" {
  # checkov:skip=CKV2_AZURE_1: customer-managed keys cost extra (Key Vault + ops); Microsoft-managed encryption is on.
  # checkov:skip=CKV2_AZURE_33: a private endpoint needs a VNet and VPN to reach it from the laptop and GitHub; access is Entra-only instead.
  # checkov:skip=CKV_AZURE_59: public endpoint kept on purpose (see above); shared keys and anonymous access are off.
  # checkov:skip=CKV_AZURE_33: queue logging irrelevant, no queues are used.
  # checkov:skip=CKV_AZURE_206: LRS is enough for a lab; geo-replication doubles the cost.
  # checkov:skip=CKV2_AZURE_47: anonymous blob access is already disabled (allow_nested_items_to_be_public = false).
  name                     = "stasltfstate${random_string.suffix.result}"
  resource_group_name      = azurerm_resource_group.state.name
  location                 = azurerm_resource_group.state.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  account_kind             = "StorageV2"

  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false # no anonymous reads, ever
  shared_access_key_enabled       = false # only Entra ID identities can read/write
  default_to_oauth_authentication = true

  blob_properties {
    versioning_enabled = true # every state write keeps the previous version
    delete_retention_policy {
      days = 7 # deleted state can be recovered for a week
    }
    container_delete_retention_policy {
      days = 7
    }
  }

  sas_policy {
    expiration_period = "00.01:00:00"
  }

  tags = local.tags
}

resource "azurerm_storage_container" "state" {
  # checkov:skip=CKV2_AZURE_21: blob read logs would go to the lab workspace, which is built after this; accepted for a short-lived lab.
  name                  = "tfstate"
  storage_account_id    = azurerm_storage_account.state.id
  container_access_type = "private"
}

# The signed-in admin gets data access to the state, nothing broader.
resource "azurerm_role_assignment" "state_admin" {
  scope                = azurerm_storage_account.state.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = data.azurerm_client_config.me.object_id
}

output "backend_config" {
  description = "Values for the backend block in terraform/lab/versions.tf"
  value = {
    resource_group_name  = azurerm_resource_group.state.name
    storage_account_name = azurerm_storage_account.state.name
    container_name       = azurerm_storage_container.state.name
  }
}
