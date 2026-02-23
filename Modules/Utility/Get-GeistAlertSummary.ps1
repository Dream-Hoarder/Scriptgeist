function Get-GeistAlertSummary {
    [CmdletBinding()]
    param (
        [ValidateRange(1, 1440)]
        [int]$MinutesBack = 15,

        [string]$LogPath,

        [switch]$IncludeAllTypes,

        [switch]$RawOutput
    )

    try {
        Write-Host "[*] Generating alert summary for the past $MinutesBack minute(s)..." -ForegroundColor Cyan

        $logFile = if ($LogPath) {
            $LogPath
        } else {
            $rootPath = if ($PSScriptRoot) {
                $PSScriptRoot -replace '[/\\]Modules([/\\].*)?$', ''
            } else {
                $pwd.Path
            }
            Join-Path $rootPath 'Logs' 'Scriptgeist.log'
        }

        if (-not (Test-Path $logFile)) {
            Write-Warning "No log file found at: $logFile"
            Write-GeistLog -Message "Log file not found for alert summary: $logFile" -Type "Warning"
            return $null
        }

        $cutoff = (Get-Date).AddMinutes(-$MinutesBack)
        $typePattern = if ($IncludeAllTypes) { '(Alert|Warning|Error)' } else { 'Alert' }
        $regex = "^\[(?<Timestamp>[\d\-:\s]+)\] \[(?<Type>$typePattern)\] (?<Message>.+)$"
        $alertEntries = [System.Collections.Generic.List[PSCustomObject]]::new()

        $logContent = Get-Content -Path $logFile -Encoding UTF8 -ErrorAction Stop

        foreach ($line in $logContent) {
            if ($line -match $regex) {
                try {
                    $timestamp = [datetime]$Matches['Timestamp']
                    if ($timestamp -ge $cutoff) {
                        $alertEntries.Add([PSCustomObject]@{
                            Timestamp = $timestamp
                            Type      = $Matches['Type']
                            Message   = $Matches['Message']
                        })
                    }
                } catch {
                    continue
                }
            }
        }

        $sortedEntries = $alertEntries | Sort-Object Timestamp

        if ($RawOutput) {
            return $sortedEntries
        }

        if ($sortedEntries.Count -eq 0) {
            Write-Host "No alerts found in the last $MinutesBack minutes." -ForegroundColor Green
            Write-GeistLog -Message "No alerts found in last $MinutesBack minutes (summary)"
            return $null
        }

        Write-Host "`nAlerts from the last $MinutesBack minutes:" -ForegroundColor Cyan
        $sortedEntries | Format-Table -AutoSize

        Write-GeistLog -Message "Returned $($sortedEntries.Count) alert(s) in summary window ($MinutesBack min)"

        return $sortedEntries

    } catch {
        $errorMessage = "Error in Get-GeistAlertSummary: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}
