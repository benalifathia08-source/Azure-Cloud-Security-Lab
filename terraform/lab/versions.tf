terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    azuread = { source = "hashicorp/azuread", version = "~> 3.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }

  # State lives in the Storage account made by terraform/bootstrap.
  # use_azuread_auth: Terraform signs in with Entra ID; the account has no shared keys.
  # The names below are not secrets: nobody can read the state without an Entra role on it.
  backend "azurerm" {
    resource_group_name  = "rg-asl-tfstate"
    storage_account_name = "stasltfstatetae43q"
    container_name       = "tfstate"
    key                  = "lab.tfstate"
    use_azuread_auth     = true
  }
}

provider "azurerm" {
  features {
    key_vault {
      # Purge protection is on, so a deleted vault stays recoverable for 7 days and then disappears by itself.
      purge_soft_delete_on_destroy = false
    }
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
  resource_provider_registrations = "none" # see scripts/01-register-providers.ps1
  storage_use_azuread             = true
}

provider "azuread" {}
