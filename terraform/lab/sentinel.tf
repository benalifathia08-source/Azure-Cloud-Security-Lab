# -----------------------------------------------------------------------------
# Microsoft Sentinel (M4): switched on for the existing log workspace.
# Cost: 31-day free trial (10 GB/day); the workspace itself stops at 0.5 GB/day.
# -----------------------------------------------------------------------------

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "main" {
  workspace_id = azurerm_log_analytics_workspace.main.id
}
