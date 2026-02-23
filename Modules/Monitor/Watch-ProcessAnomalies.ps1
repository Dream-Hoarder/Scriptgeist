function Watch-ProcessAnomalies {
    [CmdletBinding()]
    param (
        [ValidateRange(5, 300)]
        [int]$CheckIntervalSeconds = 30,

        [switch]$AttentionOnly,

        [string[]]$CustomSuspiciousProcesses
    )

    try {
        Write-Host "[*] Monitoring for suspicious processes..." -ForegroundColor Yellow
        Write-GeistLog -Message "Started Watch-ProcessAnomalies"

        $global:Scriptgeist_ProcessAnomaliesRunning = $true

        $suspiciousPatterns = if ($CustomSuspiciousProcesses) {
            $CustomSuspiciousProcesses -join '|'
        } else {
            'mimikatz|ncat|nc\.|certutil|bitsadmin|nmap|meterpreter|mshta|wget|curl|procdump|lazagne|kerveros|rubeus|bloodhound|sharphound'
        }

        $seenPIDs = @{}

        while ($global:Scriptgeist_ProcessAnomaliesRunning) {
            try {
                $procs = Get-Process -ErrorAction SilentlyContinue

                foreach ($proc in $procs) {
                    if ($proc.ProcessName -match $suspiciousPatterns -and -not $seenPIDs.ContainsKey($proc.Id)) {
                        $msg = "Suspicious process detected: $($proc.ProcessName) (PID: $($proc.Id))"
                        Write-Warning $msg
                        Write-GeistLog -Message $msg -Type "Alert"

                        if ($AttentionOnly) {
                            Show-GeistNotification -Title "Suspicious Process" -Message $msg
                        }

                        Invoke-ResponderFor 'Watch-ProcessAnomalies'
                        $seenPIDs[$proc.Id] = $true
                    }
                }

                Start-Sleep -Seconds $CheckIntervalSeconds
            } catch {
                Write-GeistLog -Message "Error in Watch-ProcessAnomalies: $($_.Exception.Message)" -Type "Error"
            }
        }

        Write-Host "[x] Watch-ProcessAnomalies stopped." -ForegroundColor Yellow
        Write-GeistLog -Message "Stopped Watch-ProcessAnomalies"

    } catch {
        $errorMessage = "Critical error in Watch-ProcessAnomalies: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Stop-ProcessAnomalies {
    $global:Scriptgeist_ProcessAnomaliesRunning = $false
    Write-Host "[*] Process anomaly monitoring stopping..." -ForegroundColor Yellow
}
