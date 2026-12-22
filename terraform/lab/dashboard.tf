# -----------------------------------------------------------------------------
# Dashboard: one Sentinel workbook. The queries live in dashboard/*.kql.
# -----------------------------------------------------------------------------

locals {
  dashboard_query = {
    for f in fileset("${path.module}/../../dashboard", "*.kql") :
    trimsuffix(f, ".kql") => replace(file("${path.module}/../../dashboard/${f}"), "\r\n", "\n")
  }

  # Settings shared by every query on the page
  dashboard_base = {
    version                  = "KqlItem/1.0"
    queryType                = 0
    resourceType             = "microsoft.operationalinsights/workspaces"
    timeContextFromParameter = "TimeRange"
  }
  one_blue_bar = { formatter = 3, formatOptions = { min = 0, palette = "blue", customColumnWidthSetting = "20ch" } }

  dashboard = {
    version             = "Notebook/1.0"
    fallbackResourceIds = [lower(azurerm_log_analytics_workspace.main.id)]
    items = [
      { type = 1, name = "title", content = {
        json = "## Azure security lab: alerts at a glance\nEvery incident here comes from my own lab: planned attack tests and my own admin work. No real attacker."
      } },
      { type = 9, name = "filters", content = {
        version      = "KqlParameterItem/1.0"
        style        = "pills"
        queryType    = 0
        resourceType = "microsoft.operationalinsights/workspaces"
        parameters = [{
          id           = "0d9b6c1e-52a7-4a0f-8f6e-1b7f5a3c9e21"
          version      = "KqlParameterItem/1.0"
          name         = "TimeRange"
          label        = "Period"
          type         = 4
          isRequired   = true
          value        = { durationMs = 2592000000 }
          typeSettings = { selectableValues = [for days in [1, 7, 30] : { durationMs = days * 86400000 }] }
        }]
      } },
      { type = 3, name = "key-numbers", content = merge(local.dashboard_base, {
        query         = local.dashboard_query["1-key-numbers"]
        size          = 1
        visualization = "tiles"
        tileSettings = {
          titleContent      = { columnMatch = "Name", formatter = 1 }
          leftContent       = { columnMatch = "Value", formatter = 12, formatOptions = { palette = "none" }, numberFormat = { unit = 17, options = { style = "decimal", maximumFractionDigits = 1 } } }
          showBorder        = true
          size              = "auto"
          sortCriteriaField = "Order"
          sortOrderField    = 1
        }
      }) },
      { type = 3, name = "incidents-per-rule", content = merge(local.dashboard_base, {
        title         = "Which rules fired, and how fast"
        query         = local.dashboard_query["2-incidents-per-rule"]
        size          = 0
        visualization = "table"
        gridSettings = { formatters = [
          { columnMatch = "Rule", formatter = 1, formatOptions = { customColumnWidthSetting = "52ch" } },
          merge({ columnMatch = "Incidents" }, local.one_blue_bar),
          merge({ columnMatch = "Median minutes", numberFormat = { unit = 0, options = { style = "decimal", maximumFractionDigits = 1 } } }, local.one_blue_bar),
          { columnMatch = "False alarms", formatter = 1, formatOptions = { customColumnWidthSetting = "18ch" } },
        ] }
      }) },
      { type = 3, name = "attack-stages", content = merge(local.dashboard_base, {
        title         = "Attack stages (MITRE ATT&CK); one incident can count in two"
        query         = local.dashboard_query["3-attack-stages"]
        size          = 0
        visualization = "table"
        gridSettings  = { formatters = [merge({ columnMatch = "Incidents" }, local.one_blue_bar)] }
      }) },
      { type = 3, name = "log-health", content = merge(local.dashboard_base, {
        title         = "Are the logs still arriving?"
        query         = local.dashboard_query["4-log-health"]
        size          = 1
        visualization = "table"
        gridSettings = { formatters = [{
          columnMatch = "State"
          formatter   = 18
          formatOptions = {
            thresholdsOptions = "icons"
            thresholdsGrid = [
              { operator = "==", thresholdValue = "Arriving", representation = "success", text = "{0}{1}" },
              { operator = "Default", representation = "2", text = "{0}{1}" },
            ]
          }
        }] }
      }) },
    ]
  }
}

resource "azurerm_application_insights_workbook" "dashboard" {
  name                = "b7a3f0d4-6c1e-4f0b-9d52-7e8c2a916f33"
  display_name        = "Azure security lab: alerts at a glance"
  resource_group_name = azurerm_log_analytics_workspace.main.resource_group_name
  location            = var.location
  source_id           = lower(azurerm_log_analytics_workspace.main.id)
  category            = "sentinel"
  data_json           = jsonencode(local.dashboard)
  tags                = local.tags
}
