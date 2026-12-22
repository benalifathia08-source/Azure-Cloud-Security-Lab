# -----------------------------------------------------------------------------
# Entra ID identities (v1, hardened).
# "Fixed #n" marks where a planted mistake of v0 (git tag v0) was corrected.
# Passwords are random, long and never shown or used: these accounts exist to be
# scanned and, later, to be the target of scripted attacks.
# -----------------------------------------------------------------------------

resource "random_password" "user" {
  for_each         = toset(["ops", "analyst"])
  length           = 32
  special          = true
  override_special = "!#%*-_=+"
}

# Fixed #6: the everyday account can look, but not change anything.
# Admin work is done with the separate lab-owner account only.
resource "azuread_user" "ops" {
  user_principal_name   = "lab-ops-admin@${local.domain}"
  display_name          = "Lab Ops Admin"
  password              = random_password.user["ops"].result
  force_password_change = true
}

resource "azurerm_role_assignment" "ops_reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = azuread_user.ops.object_id
}

# A normal user, used later as the "victim" and "attacker" in detection tests.
resource "azuread_user" "analyst" {
  user_principal_name   = "lab-analyst@${local.domain}"
  display_name          = "Lab Analyst"
  password              = random_password.user["analyst"].result
  force_password_change = true
}

resource "azuread_group" "analysts" {
  display_name     = "grp-${var.prefix}-analysts"
  security_enabled = true
  members          = [azuread_user.analyst.object_id]
}

# Fixed #5: the app has no secret at all (see the federated credential below).
resource "azuread_application" "reporting" {
  display_name = "app-${var.prefix}-reporting"
  owners       = [data.azurerm_client_config.current.object_id]
}

resource "azuread_service_principal" "reporting" {
  client_id = azuread_application.reporting.client_id
  owners    = [data.azurerm_client_config.current.object_id]
}

# The app trusts tokens of the VM's managed identity instead of a password.
# Azure issues and renews those tokens, so there is nothing to store, leak or rotate.
resource "azuread_application_federated_identity_credential" "reporting" {
  # checkov:skip=CKV_AZURE_249: this check is for GitHub Actions; here the trusted party is our own managed identity
  application_id = azuread_application.reporting.id
  display_name   = "trust-vm-identity"
  description    = "The lab VM signs in as this app without a secret"
  issuer         = "https://login.microsoftonline.com/${data.azurerm_client_config.current.tenant_id}/v2.0"
  subject        = azurerm_user_assigned_identity.vm.principal_id
  audiences      = ["api://AzureADTokenExchange"]
}
