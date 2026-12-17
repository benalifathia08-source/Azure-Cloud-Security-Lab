# -----------------------------------------------------------------------------
# Logging foundation (M1). Built first, so every later change is recorded.
# Sentinel will be switched on for this workspace in M4.
# -----------------------------------------------------------------------------

resource "azurerm_resource_group" "monitor" {
  name     = "rg-${var.prefix}-monitor"
  location = var.location
  tags     = local.tags
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "law-${var.prefix}-${local.sfx}"
  resource_group_name = azurerm_resource_group.monitor.name
  location            = azurerm_resource_group.monitor.location
  sku                 = "PerGB2018"
  retention_in_days   = 30                   # 30 days is included in the price
  daily_quota_gb      = var.log_daily_cap_gb # ingestion stops for the day at the cap
  tags                = local.tags
}

# Azure Activity log: every control-plane action in the subscription
# (who created, changed or deleted what, role assignments, policy events).
resource "azurerm_monitor_diagnostic_setting" "activity_log" {
  name                       = "activity-to-law"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log { category = "Administrative" }
  enabled_log { category = "Security" }
  enabled_log { category = "Policy" }
  enabled_log { category = "Alert" }
}

# Entra ID audit log: user, group, role, app and consent changes.
# (Sign-in logs would need an Entra P1/P2 licence, which this lab does not buy.)
resource "azurerm_monitor_aad_diagnostic_setting" "entra_audit" {
  name                       = "entra-audit-to-law"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log { category = "AuditLogs" }
}
