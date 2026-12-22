# -----------------------------------------------------------------------------
# Microsoft Sentinel (M4): switched on for the existing log workspace.
# Cost: 31-day free trial (10 GB/day); the workspace itself stops at 0.5 GB/day.
# -----------------------------------------------------------------------------

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "main" {
  workspace_id = azurerm_log_analytics_workspace.main.id
}

# One YAML file per detection in detections/, so a rule can be read and reviewed without knowing Terraform.
locals {
  detections = {
    for f in fileset("${path.module}/../../detections", "*.yaml") :
    trimsuffix(f, ".yaml") => yamldecode(file("${path.module}/../../detections/${f}"))
  }
}

# Every 5 minutes each rule looks at the records that ARRIVED in the last 5 minutes (ingestion_time in the query),
# not at those that happened then. Azure logs come in minutes late, so filtering on event time would miss some.
# The window has a start AND an end: Sentinel runs rules on a clock 5 minutes behind, and without the end one event alerted twice.
# The 1-hour period lets a rule find the matching "Start" event of a finished action.
resource "azurerm_sentinel_alert_rule_scheduled" "detection" {
  for_each                   = local.detections
  name                       = each.key
  display_name               = "${each.value.id} ${each.value.name}"
  description                = each.value.description
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.main.workspace_id
  severity                   = each.value.severity
  tactics                    = each.value.tactics
  techniques                 = each.value.techniques
  query                      = each.value.query
  query_frequency            = "PT5M"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0

  event_grouping {
    aggregation_method = "AlertPerResult" # one alert per event, so nothing is hidden behind a count
  }

  dynamic "entity_mapping" {
    for_each = each.value.entities
    content {
      entity_type = entity_mapping.value.type
      field_mapping {
        identifier  = entity_mapping.value.identifier
        column_name = entity_mapping.value.column
      }
    }
  }
}
