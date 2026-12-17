# -----------------------------------------------------------------------------
# Entra ID identities (M2, version v0).
# Lines marked "PLANTED #n" are deliberate mistakes; M3 fixes each one in its own commit.
# Passwords are random, long and never shown or used: these accounts exist to be
# scanned and, later, to be the target of scripted attacks.
# -----------------------------------------------------------------------------

resource "random_password" "user" {
  for_each         = toset(["ops", "analyst"])
  length           = 32
  special          = true
  override_special = "!#%*-_=+"
}

# PLANTED #6: an everyday account with standing Owner on the whole subscription.
resource "azuread_user" "ops" {
  user_principal_name   = "lab-ops-admin@${local.domain}"
  display_name          = "Lab Ops Admin"
  password              = random_password.user["ops"].result
  force_password_change = true
}

resource "azurerm_role_assignment" "ops_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner" # PLANTED #6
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

# PLANTED #5: an app registration that authenticates with a long-lived client secret.
resource "azuread_application" "reporting" {
  display_name = "app-${var.prefix}-reporting"
  owners       = [data.azurerm_client_config.current.object_id]
}

resource "azuread_service_principal" "reporting" {
  client_id = azuread_application.reporting.client_id
  owners    = [data.azurerm_client_config.current.object_id]
}

resource "azuread_application_password" "reporting" {
  application_id = azuread_application.reporting.id
  display_name   = "v0-long-lived-secret"
  end_date       = "2028-12-17T00:00:00Z" # PLANTED #5: valid for 2 years
}
