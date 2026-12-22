<#
.SYNOPSIS
  Registers only the Azure resource providers this lab uses (step M0). Free; run once.

.DESCRIPTION
  A new subscription can't create VMs, Key Vaults etc. until each "resource provider" is
  registered. The Terraform azurerm provider can do this automatically, but it then registers
  dozens of providers we don't need. We register the short list ourselves and tell Terraform
  not to (resource_provider_registrations = "none"), so the subscription stays minimal.
#>
$ErrorActionPreference = 'Stop'
$providers = @(
  'Microsoft.Compute', 'Microsoft.Network', 'Microsoft.Storage', 'Microsoft.KeyVault',
  'Microsoft.ManagedIdentity', 'Microsoft.OperationalInsights', 'Microsoft.OperationsManagement',
  'Microsoft.Insights', 'Microsoft.Security', 'Microsoft.SecurityInsights', 'Microsoft.PolicyInsights',
  'Microsoft.Logic', 'Microsoft.Web' # the Sentinel playbook (Logic App) and its connection
)
foreach ($p in $providers) { az provider register --namespace $p --wait | Out-Null; "$p registered" }
