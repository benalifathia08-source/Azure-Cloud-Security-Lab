<#
.SYNOPSIS
  Registers only the Azure resource providers this lab uses. Free; run once.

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

# The VM encrypts its disks on the host. Azure asks every subscription to switch this free feature on once.
az feature register --namespace Microsoft.Compute --name EncryptionAtHost --only-show-errors | Out-Null
$deadline = (Get-Date).AddMinutes(20)
while ((az feature show --namespace Microsoft.Compute --name EncryptionAtHost --query properties.state -o tsv) -ne 'Registered') {
  if ((Get-Date) -gt $deadline) { throw 'EncryptionAtHost is still not registered after 20 minutes. Run this script again later.' }
  Start-Sleep -Seconds 15
}
az provider register --namespace Microsoft.Compute --wait | Out-Null
'EncryptionAtHost registered'
