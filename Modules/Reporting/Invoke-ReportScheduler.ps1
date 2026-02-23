function Invoke-ReportScheduler {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [ValidateSet('Hourly', 'Daily', 'Weekly', 'Monthly')]
        [string]$Schedule = 'Daily',

        [string]$OutputPath = "$PSScriptRoot\..\..\Logs\Reports",

        [ValidateSet('Text', 'JSON', 'HTML')]
        [string]$Format = 'HTML',

        [switch]$Redact,

        [switch]$IncludeThreatScore,

        [string]$EmailTo,

        [string]$SmtpServer = 'smtp.example.com',

        [switch]$StartNow
    )

    Write-Host "[*] Initializing Report Scheduler..." -ForegroundColor Cyan
    Write-GeistLog -Message "Started Invoke-ReportScheduler [$Schedule]"

    $global:Scriptgeist_ReportSchedulerRunning = $true

    if (-not (Test-Path $OutputPath)) {
        try {
            New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
            Write-GeistLog -Message "Created report output directory: $OutputPath"
        } catch {
            Write-GeistLog -Message "Failed to create output directory: $_" -Type Error
            return
        }
    }

    $intervalMinutes = switch ($Schedule) {
        'Hourly' { 60 }
        'Daily' { 1440 }
        'Weekly' { 10080 }
        'Monthly' { 43200 }
    }

    function New-ScheduledReport {
        param ($Format, $OutputPath, $Redact, $IncludeThreatScore, $EmailTo, $SmtpServer)

        $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $extension = $Format.ToLower()
        if ($extension -eq 'text') { $extension = 'txt' }

        $reportPath = Join-Path $OutputPath "Scriptgeist_Report_$timestamp.$extension"

        $exportParams = @{
            OutputPath        = $reportPath
            Format            = $Format
            Redact            = $Redact
            IncludeThreatScore = $IncludeThreatScore
        }

        if ($EmailTo) {
            $exportParams['SendEmail'] = $true
            $exportParams['EmailTo'] = $EmailTo
            $exportParams['SmtpServer'] = $SmtpServer
        }

        try {
            Export-GeistReport @exportParams
            Write-GeistLog -Message "Scheduled report generated: $reportPath"
            Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Report generated: $reportPath" -ForegroundColor Green
        } catch {
            Write-GeistLog -Message "Failed to generate scheduled report: $_" -Type Error
            Write-Warning "Report generation failed: $_"
        }
    }

    if ($StartNow) {
        New-ScheduledReport -Format $Format -OutputPath $OutputPath -Redact $Redact -IncludeThreatScore $IncludeThreatScore -EmailTo $EmailTo -SmtpServer $SmtpServer
    }

    Write-Host "[+] Report scheduler running. Next report in $intervalMinutes minutes ($Schedule)." -ForegroundColor Yellow

    while ($global:Scriptgeist_ReportSchedulerRunning) {
        Start-Sleep -Seconds ($intervalMinutes * 60)

        if ($PSCmdlet.ShouldProcess("Scheduled Report", "Generate $Schedule report")) {
            New-ScheduledReport -Format $Format -OutputPath $OutputPath -Redact $Redact -IncludeThreatScore $IncludeThreatScore -EmailTo $EmailTo -SmtpServer $SmtpServer
        }
    }

    Write-GeistLog -Message "Stopped Invoke-ReportScheduler"
    Write-Host "[x] Report scheduler stopped." -ForegroundColor Yellow
}

function Stop-ReportScheduler {
    $global:Scriptgeist_ReportSchedulerRunning = $false
    Write-Host "[*] Report scheduler stopping..." -ForegroundColor Yellow
}
