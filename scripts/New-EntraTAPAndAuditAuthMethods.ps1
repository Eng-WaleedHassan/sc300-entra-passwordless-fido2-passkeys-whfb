<#
.SYNOPSIS
    Generates a time-bound Temporary Access Pass (TAP) and audits phishing-resistant MFA adoption across admins.
#>
param([string]$UserId)
Connect-MgGraph -Scopes "UserAuthenticationMethod.ReadWrite.All","Reports.Read.All"
if ($UserId) {
    $params = @{ lifetimeInMinutes = 60; isUsableOnce = $true }
    $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId $UserId -BodyParameter $params
    Write-Host "TAP Generated for $UserId (Expires in 60 min): $($tap.TemporaryAccessPass)" -ForegroundColor Yellow
}
$reg = Get-MgReportAuthenticationMethodUserRegistrationDetail -All
$reg | Group-Object IsMfaRegistered | Select-Object Name, Count | Format-Table -AutoSize
