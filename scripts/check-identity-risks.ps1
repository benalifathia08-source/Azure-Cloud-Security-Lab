<#
.SYNOPSIS
  Own checks for risks the scanners report poorly (PLANTED #4, #5, #6). Read-only.
.DESCRIPTION
  1. Who holds Owner or User Access Administrator on the subscription, and is it a person,
     a managed identity or an app?
  2. Which app registrations use client secrets, and how long are they valid?
  Writes results/<Version>/identity-checks.json
#>
param([string]$Version = 'v0')
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 wraps arrays as {value, Count} in JSON; this removes that.
Remove-TypeData System.Array -ErrorAction SilentlyContinue
$sub = az account show --query id -o tsv
$assign = az role assignment list --scope "/subscriptions/$sub" --include-inherited `
  --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='User Access Administrator'].{role:roleDefinitionName, type:principalType, name:principalName, scope:scope}" -o json | ConvertFrom-Json
# Privacy: the lab owner's personal sign-in name must not end up in a public file.
foreach ($x in $assign) { if ($x.name -like '*#EXT#*') { $x.name = 'lab-owner (personal account, redacted)' } }
$apps = az rest --method get --url 'https://graph.microsoft.com/v1.0/applications?$select=displayName,passwordCredentials,keyCredentials' -o json | ConvertFrom-Json
$secrets = foreach ($a in $apps.value) {
  foreach ($p in $a.passwordCredentials) {
    $days = [int]((Get-Date $p.endDateTime) - (Get-Date $p.startDateTime)).TotalDays
    [pscustomobject]@{ app = $a.displayName; secret = $p.displayName; validDays = $days; risky = ($days -gt 180) }
  }
}
$out = [pscustomobject]@{
  date = (Get-Date).ToString('s'); version = $Version
  privilegedAssignments = $assign
  standingPrivilegedNonHuman = @($assign | Where-Object { $_.type -ne 'User' }).Count
  appSecrets = $secrets
  longLivedSecrets = @($secrets | Where-Object risky).Count
}
New-Item -ItemType Directory -Force "results/$Version" | Out-Null
# Privacy: the tenant domain is built from the owner's e-mail address; replace it.
$domain = az rest --method get --url 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains' --query 'value[0].verifiedDomains[0].name' -o tsv
($out | ConvertTo-Json -Depth 5).Replace($domain, '<tenant>.onmicrosoft.com').Replace($sub, '<subscription-id>') | Set-Content "results/$Version/identity-checks.json" -Encoding utf8
Get-Content "results/$Version/identity-checks.json"
