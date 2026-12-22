<#
.SYNOPSIS
  Creates the lab's cost alert. Run once, after `az login`.

.DESCRIPTION
  One subscription budget of 15 USD per month with three e-mail alerts:
    - actual spend reaches  33% (about 5 USD)
    - actual spend reaches 100% (15 USD)
    - forecast says the month will reach 100%
  On a Free Trial subscription the spend is taken from the free credit, so these
  alerts tell us how fast the credit is used. They never stop or charge anything.

  Why a script and not Terraform: the budget must exist BEFORE anything else is
  deployed, and it must survive `terraform destroy` of the lab.

.PARAMETER Email
  Where Azure sends the alerts.
#>
param(
    [Parameter(Mandatory = $true)][string]$Email,
    [int]$Amount = 15
)
$ErrorActionPreference = 'Stop'

$sub = az account show --query id -o tsv
if (-not $sub) { throw 'Not signed in. Run az login first.' }

# Azure refuses a budget that starts in a past month, so it starts with the current one.
$now   = [DateTime]::UtcNow
$inv   = [Globalization.CultureInfo]::InvariantCulture
$start = $now.ToString('yyyy-MM', $inv) + '-01T00:00:00Z'
$end   = $now.AddYears(1).ToString('yyyy-MM', $inv) + '-01T00:00:00Z'

$body = @{
    properties = @{
        category   = 'Cost'
        amount     = $Amount
        timeGrain  = 'Monthly'
        timePeriod = @{ startDate = $start; endDate = $end }
        notifications = @{
            actual_5usd   = @{ enabled = $true; operator = 'GreaterThanOrEqualTo'; threshold = 33;  thresholdType = 'Actual';     contactEmails = @($Email) }
            actual_15usd  = @{ enabled = $true; operator = 'GreaterThanOrEqualTo'; threshold = 100; thresholdType = 'Actual';     contactEmails = @($Email) }
            forecast_15   = @{ enabled = $true; operator = 'GreaterThanOrEqualTo'; threshold = 100; thresholdType = 'Forecasted'; contactEmails = @($Email) }
        }
    }
} | ConvertTo-Json -Depth 6 -Compress

$file = New-TemporaryFile
Set-Content -Path $file -Value $body -Encoding utf8
az rest --method put `
  --url "https://management.azure.com/subscriptions/$sub/providers/Microsoft.Consumption/budgets/budget-lab-monthly?api-version=2023-05-01" `
  --body "@$file" --headers "Content-Type=application/json" `
  --query "{name:name, amount:properties.amount, grain:properties.timeGrain, alerts:keys(properties.notifications)}" -o json
Remove-Item $file
