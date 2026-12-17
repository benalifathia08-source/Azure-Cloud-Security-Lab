# Shared data and naming used by every file.

data "azurerm_client_config" "current" {}
data "azurerm_subscription" "current" {}
data "azuread_domains" "default" {
  only_initial = true
}

resource "random_string" "suffix" {
  length  = 5
  upper   = false
  special = false
}

locals {
  domain = data.azuread_domains.default.domains[0].domain_name
  sfx    = random_string.suffix.result
  tags = {
    project = "azure-cloud-security-lab"
    managed = "terraform"
    data    = "fake-only" # nothing real is ever stored in this lab
  }
}
