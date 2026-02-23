function Watch-RemoteAccessChanges {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [ValidateRange(1, 1440)]
        [int]$SinceMinutes = 20,

        [switch]$AttentionOnly,

        [ValidateSet("Passive", "Interactive", "Remedial")]
        [string]$Category = "Passive"
    )

    try {
        Write-Host "[*] Monitoring remote access attempts..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-RemoteAccessChanges [$Category]"

        $cutoffTime = (Get-Date).AddMinutes(-$SinceMinutes)
        $alerts = [System.Collections.Generic.List[PSCustomObject]]::new()

        if ($IsWindows) {
            $windowsAlerts = Get-WindowsRemoteAccessEvents -CutoffTime $cutoffTime -Category $Category -AttentionOnly:$AttentionOnly
            $alerts.AddRange($windowsAlerts)
        } elseif ($IsLinux -or $IsMacOS) {
            $unixAlerts = Get-UnixRemoteAccessEvents -Category $Category -AttentionOnly:$AttentionOnly
            $alerts.AddRange($unixAlerts)
        } else {
            Write-Warning "Unsupported platform for Watch-RemoteAccessChanges"
            Write-GeistLog -Message "[Warning][$Category] Unsupported OS in Watch-RemoteAccessChanges" -Type "Warning"
            return $null
        }

        $result = Format-RemoteAccessResults -Alerts $alerts -Category $Category
        return $result

    } catch {
        $errorMessage = "Critical error in Watch-RemoteAccessChanges: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}

function Get-WindowsRemoteAccessEvents {
    param (
        [datetime]$CutoffTime,
        [string]$Category,
        [switch]$AttentionOnly
    )

    $alerts = @()
    $eventIDs = @(4624, 4625, 4778, 4779)

    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = $eventIDs
            StartTime = $CutoffTime
        } -ErrorAction SilentlyContinue

        foreach ($event in $events) {
            $isSuspicious = $event.Id -in 4625, 4778
            if (-not $AttentionOnly -or $isSuspicious) {
                $msg = "[$($event.TimeCreated)] [RemoteAccess][$Category] EventID: $($event.Id)"
                $alerts += [PSCustomObject]@{
                    Timestamp   = $event.TimeCreated
                    EventId     = $event.Id
                    Message     = $msg
                    Suspicious  = $isSuspicious
                }
            }
        }
    } catch {
        Write-GeistLog -Message "[Warning][$Category] Failed to query Windows Security logs: $($_.Exception.Message)" -Type "Warning"
    }

    return $alerts
}

function Get-UnixRemoteAccessEvents {
    param (
        [string]$Category,
        [switch]$AttentionOnly
    )

    $alerts = @()
    $logFiles = @("/var/log/auth.log", "/var/log/secure", "/var/log/system.log")

    foreach ($log in $logFiles) {
        if (-not (Test-Path $log)) { continue }

        try {
            $lines = Get-Content $log -Tail 300 -ErrorAction SilentlyContinue

            foreach ($line in $lines) {
                if ($line -match "sshd|rsh|telnet|vnc|remote|Accepted|Failed password|connection closed") {
                    $isSuspicious = $line -match "Failed|unauthorized|denied"
                    if (-not $AttentionOnly -or $isSuspicious) {
                        $alerts += [PSCustomObject]@{
                            Timestamp  = Get-Date
                            EventId    = "LogEntry"
                            Message    = "[RemoteAccess][$Category] $line"
                            Suspicious = $isSuspicious
                        }
                    }
                }
            }
        } catch {
            Write-GeistLog -Message "[Warning][$Category] Error reading '$log': $($_.Exception.Message)" -Type "Warning"
        }
    }

    return $alerts
}

function Format-RemoteAccessResults {
    param ($Alerts, [string]$Category)

    foreach ($alert in $Alerts) {
        Submit-Alert -Message $alert.Message -Source "Watch-RemoteAccessChanges" -Category $Category -AttentionOnly:$($alert.Suspicious)
    }

    if ($Alerts.Count -eq 0) {
        Write-Host "[+] No remote access anomalies found." -ForegroundColor Green
        Write-GeistLog -Message "No suspicious remote access activity detected [$Category]"
        return $null
    }

    Write-Host "[!] $($Alerts.Count) remote access events detected." -ForegroundColor Yellow
    Write-GeistLog -Message "Completed Watch-RemoteAccessChanges with $($Alerts.Count) events [$Category]"

    return $Alerts
}
