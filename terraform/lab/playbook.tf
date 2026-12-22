# -----------------------------------------------------------------------------
# Playbook: when one of our rules opens an incident, a Logic App writes the
# matching checklist ("response" in detections/*.yaml) into it as a comment.
# It only writes a comment: decisions such as blocking a user stay with a person.
# -----------------------------------------------------------------------------

locals {
  checklists = {
    for d in values(local.detections) : d.id => join("", concat(
      ["<p><b>First steps for ${d.id}</b></p><ol>"], [for s in d.response : "<li>${s}</li>"], ["</ol>"]
    ))
  }
  sentinel_connector = "${data.azurerm_subscription.current.id}/providers/Microsoft.Web/locations/${var.location}/managedApis/azuresentinel"
}

# Own resource group, because Sentinel must receive the right to start playbooks on a whole group.
resource "azurerm_resource_group" "playbooks" {
  name     = "rg-${var.prefix}-playbooks"
  location = var.location
  tags     = local.tags
}

# An ARM template, because Terraform has no resource for a Sentinel connection that signs in with a managed identity (no password).
resource "azurerm_resource_group_template_deployment" "checklist" {
  name                = "playbook-checklist"
  resource_group_name = azurerm_resource_group.playbooks.name
  deployment_mode     = "Incremental"
  template_content = jsonencode({
    "$schema"      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
    contentVersion = "1.0.0.0"
    resources = [
      {
        type       = "Microsoft.Web/connections"
        apiVersion = "2016-06-01"
        name       = "con-sentinel"
        location   = var.location
        kind       = "V1"
        properties = {
          displayName        = "Sentinel (managed identity)"
          parameterValueType = "Alternative"
          api                = { id = local.sentinel_connector }
        }
      },
      {
        type       = "Microsoft.Logic/workflows"
        apiVersion = "2019-05-01"
        name       = "pb-${var.prefix}-checklist"
        location   = var.location
        identity   = { type = "SystemAssigned" }
        dependsOn  = ["[resourceId('Microsoft.Web/connections', 'con-sentinel')]"]
        properties = {
          state = "Enabled"
          definition = {
            "$schema"      = "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#"
            contentVersion = "1.0.0.0"
            parameters = {
              "$connections" = { type = "Object", defaultValue = {} }
              checklists     = { type = "Object", defaultValue = {} }
            }
            triggers = {
              Microsoft_Sentinel_incident = {
                type = "ApiConnectionWebhook"
                inputs = {
                  body = { callback_url = "@{listCallbackUrl()}" }
                  host = { connection = { name = "@parameters('$connections')['azuresentinel']['connectionId']" } }
                  path = "/incident-creation"
                }
              }
            }
            actions = {
              Write_checklist = {
                type     = "ApiConnection"
                runAfter = {}
                inputs = {
                  method = "post"
                  host   = { connection = { name = "@parameters('$connections')['azuresentinel']['connectionId']" } }
                  path   = "/Incidents/Comment"
                  body = {
                    incidentArmId = "@triggerBody()?['object']?['id']"
                    message       = "@{coalesce(parameters('checklists')?[substring(triggerBody()?['object']?['properties']?['title'], 0, 3)], '<p>No checklist for this rule.</p>')}"
                  }
                }
              }
            }
          }
          parameters = {
            "$connections" = {
              value = {
                azuresentinel = {
                  connectionId         = "[resourceId('Microsoft.Web/connections', 'con-sentinel')]"
                  connectionName       = "con-sentinel"
                  id                   = local.sentinel_connector
                  connectionProperties = { authentication = { type = "ManagedServiceIdentity" } }
                }
              }
            }
            checklists = { value = local.checklists }
          }
        }
      }
    ]
    outputs = {
      workflowId  = { type = "string", value = "[resourceId('Microsoft.Logic/workflows', 'pb-${var.prefix}-checklist')]" }
      principalId = { type = "string", value = "[reference(resourceId('Microsoft.Logic/workflows', 'pb-${var.prefix}-checklist'), '2019-05-01', 'Full').identity.principalId]" }
    }
  })
}

locals {
  playbook = jsondecode(azurerm_resource_group_template_deployment.checklist.output_content)
}

# The playbook may work on incidents of this workspace, and nothing else.
resource "azurerm_role_assignment" "playbook_responder" {
  scope                = azurerm_log_analytics_workspace.main.id
  role_definition_name = "Microsoft Sentinel Responder"
  principal_id         = local.playbook.principalId.value
  principal_type       = "ServicePrincipal"
}

# Sentinel's own Microsoft identity may start playbooks in this one resource group.
data "azuread_service_principal" "sentinel" {
  client_id = "98785600-1bb7-4fb9-b9fa-19afe2c8a360" # "Azure Security Insights", the same ID in every tenant
}

resource "azurerm_role_assignment" "sentinel_runs_playbooks" {
  scope                = azurerm_resource_group.playbooks.id
  role_definition_name = "Microsoft Sentinel Automation Contributor"
  principal_id         = data.azuread_service_principal.sentinel.object_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_sentinel_automation_rule" "checklist" {
  name                       = "6f1f7c1e-3d0b-4b57-9a55-0c4a3c1f2d10"
  display_name               = "Add the checklist to every new lab incident"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.main.workspace_id
  order                      = 1
  triggers_on                = "Incidents"
  triggers_when              = "Created"
  condition_json = jsonencode([{
    conditionType       = "Property"
    conditionProperties = { propertyName = "IncidentTitle", operator = "StartsWith", propertyValues = ["D0", "D1"] }
  }])

  action_playbook {
    order        = 1
    logic_app_id = local.playbook.workflowId.value
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }

  depends_on = [azurerm_role_assignment.sentinel_runs_playbooks, azurerm_role_assignment.playbook_responder]
}
