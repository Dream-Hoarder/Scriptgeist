function Watch-NetworkAnomalies {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [ValidateRange(5, 300)]
        [int]$IntervalSeconds = 30,

        [ValidateRange(1, 60)]
        [int]$SummaryIntervalMinutes = 15,

        [ValidateRange(1, 100)]
        [int]$FrequentThreshold = 10,

        [ValidateRange(1, 1000)]
        [int]$BandwidthThresholdMB = 20,

        [ValidateSet("Passive", "Interactive", "Remedial")]
        [string]$Category = "Passive",

        [switch]$AttentionOnly,

        [string[]]$CustomSuspiciousTLDs,

        [switch]$DisableGeoLookup
    )

    try {
        Write-Host "[*] Scriptgeist: Network Sentinel engaged..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-NetworkAnomalies daemon [$Category]"

        $global:Scriptgeist_NetworkMonitorRunning = $true
        $nextSummaryTime = (Get-Date).AddMinutes($SummaryIntervalMinutes)
        $summaryLog = [System.Collections.Generic.List[string]]::new()
        $connectionCounts = @{}
        $ipGeoCache = @{}
        $suspiciousTLDs = if ($CustomSuspiciousTLDs) { $CustomSuspiciousTLDs } else { @(".ru", ".tk", ".cn", ".top", ".xyz", ".ml", ".ga", ".cf") }

        $prevBandwidth = Get-NetworkBandwidthUsage

        while ($global:Scriptgeist_NetworkMonitorRunning) {
            try {
                $connections = Get-EstablishedConnections

                foreach ($conn in $connections) {
                    $key = "$($conn.RemoteAddress):$($conn.RemotePort)"

                    if ($connectionCounts.ContainsKey($key)) {
                        $connectionCounts[$key]++
                    } else {
                        $connectionCounts[$key] = 1
                        $geo = if (-not $DisableGeoLookup) { Resolve-GeoIP $conn.RemoteAddress } else { "Disabled" }
                        $msg = "[$Category] New IP: $key ($geo)"
                        Write-GeistLog -Message $msg -Type "Alert"

                        if (-not $AttentionOnly) { $summaryLog.Add($msg) }

                        $domain = Resolve-ConnectionDomain -IPAddress $conn.RemoteAddress
                        if ($domain) {
                            $tldMatch = $suspiciousTLDs | Where-Object { $domain -like "*$_" }
                            if ($tldMatch) {
                                $alert = "[$Category] Suspicious TLD in: $domain ($key)"
                                Write-GeistLog -Message $alert -Type "Warning"
                                if (-not $AttentionOnly) { $summaryLog.Add($alert) }

                                if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($domain, "Isolate suspicious connection")) {
                                    Write-GeistLog -Message "[Remedial] Would isolate/drop connection to $domain" -Type "Warning"
                                }

                                Invoke-ResponderFor 'Watch-NetworkAnomalies'
                            }
                        }
                    }

                    if ($connectionCounts[$key] -eq $FrequentThreshold) {
                        $warn = "[$Category] Frequent connection: $key ($FrequentThreshold+ times)"
                        Write-GeistLog -Message $warn -Type "Warning"
                        if (-not $AttentionOnly) { $summaryLog.Add($warn) }

                        if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($key, "Throttle frequent connection")) {
                            Write-GeistLog -Message "[Remedial] Would throttle/drop frequent connection: $key" -Type "Warning"
                        }

                        Invoke-ResponderFor 'Watch-NetworkAnomalies'
                    }
                }

                $bandwidthAlert = Test-BandwidthAnomaly -Previous $prevBandwidth -ThresholdMB $BandwidthThresholdMB
                if ($bandwidthAlert) {
                    Write-GeistLog -Message $bandwidthAlert -Type "Warning"
                    if (-not $AttentionOnly) { $summaryLog.Add($bandwidthAlert) }

                    if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess("Network", "Block bandwidth anomaly")) {
                        Write-GeistLog -Message "[Remedial] Would take network action on bandwidth anomaly." -Type "Warning"
                    }

                    Invoke-ResponderFor 'Watch-NetworkAnomalies'
                }

                $prevBandwidth = Get-NetworkBandwidthUsage

                if ((Get-Date) -ge $nextSummaryTime) {
                    Invoke-NetworkSummary -SummaryLog $summaryLog -SummaryIntervalMinutes $SummaryIntervalMinutes -AttentionOnly:$AttentionOnly
                    $nextSummaryTime = (Get-Date).AddMinutes($SummaryIntervalMinutes)
                }

                Start-Sleep -Seconds $IntervalSeconds

            } catch {
                $errorMsg = "Error in network monitor loop: $($_.Exception.Message)"
                Write-GeistLog -Message "[$Category] $errorMsg" -Type "Error"
            }
        }

        Write-GeistLog -Message "Stopped Watch-NetworkAnomalies daemon [$Category]"
        Write-Host "[x] Network monitor stopped." -ForegroundColor Yellow

    } catch {
        $errorMessage = "Critical error in Watch-NetworkAnomalies: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-EstablishedConnections {
    $connections = @()

    try {
        if ($IsWindows) {
            $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
                Where-Object { $_.RemoteAddress -notlike "127.*" -and $_.RemoteAddress -ne "::1" } |
                Select-Object RemoteAddress, RemotePort
        } elseif ($IsLinux -or $IsMacOS) {
            $raw = netstat -nt 2>$null | Select-String "ESTABLISHED"
            foreach ($line in $raw) {
                if ($line -match '\s+\d+\.\d+\.\d+\.\d+\:(\d+)\s+(\d+\.\d+\.\d+\.\d+)\:(\d+)\s+ESTABLISHED') {
                    $connections += [PSCustomObject]@{
                        RemoteAddress = $Matches[2]
                        RemotePort    = [int]$Matches[3]
                    }
                }
            }
        }
    } catch {
        Write-GeistLog -Message "Error getting connections: $($_.Exception.Message)" -Type "Warning"
    }

    return $connections
}

function Get-NetworkBandwidthUsage {
    try {
        if ($IsWindows) {
            $stats = Get-NetAdapterStatistics -ErrorAction SilentlyContinue
            if ($stats) {
                $rx = ($stats | Measure-Object -Property ReceivedBytes -Sum).Sum
                $tx = ($stats | Measure-Object -Property SentBytes -Sum).Sum
                return @{ RX = $rx; TX = $tx }
            }
        } elseif ($IsLinux) {
            $netstat = Get-Content /proc/net/dev -ErrorAction SilentlyContinue | Where-Object { $_ -match ":" }
            $rx = 0L; $tx = 0L
            foreach ($line in $netstat) {
                if ($line -match ":\s*(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)") {
                    $rx += [int64]$Matches[1]
                    $tx += [int64]$Matches[2]
                }
            }
            return @{ RX = $rx; TX = $tx }
        } elseif ($IsMacOS) {
            $output = netstat -ibn 2>$null | Select-String "en0"
            if ($output) {
                $parts = $output.Line -split '\s+'
                return @{ RX = [int64]$parts[6]; TX = [int64]$parts[9] }
            }
        }
    } catch {
        Write-GeistLog -Message "Error getting bandwidth: $($_.Exception.Message)" -Type "Warning"
    }

    return @{ RX = 0; TX = 0 }
}

function Resolve-GeoIP {
    param ([string]$IPAddress)

    try {
        $geo = Invoke-RestMethod -Uri "https://ipinfo.io/$IPAddress/json" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
        return "$($geo.country) / $($geo.org)"
    } catch {
        return "Unknown"
    }
}

function Resolve-ConnectionDomain {
    param ([string]$IPAddress)

    try {
        $entry = [System.Net.Dns]::GetHostEntry($IPAddress)
        return $entry.HostName
    } catch {
        return $null
    }
}

function Test-BandwidthAnomaly {
    param (
        $Previous,
        [int]$ThresholdMB
    )

    $current = Get-NetworkBandwidthUsage

    $deltaRX = [math]::Round(($current.RX - $Previous.RX) / 1MB, 2)
    $deltaTX = [math]::Round(($current.TX - $Previous.TX) / 1MB, 2)

    if ($deltaTX -gt $ThresholdMB -or $deltaRX -gt $ThresholdMB) {
        return "Bandwidth alert: RX=$deltaRX MB, TX=$deltaTX MB"
    }

    return $null
}

function Invoke-NetworkSummary {
    param (
        $SummaryLog,
        [int]$SummaryIntervalMinutes,
        [switch]$AttentionOnly
    )

    if ($SummaryLog.Count -gt 0 -and -not $AttentionOnly) {
        $notif = "$($SummaryLog.Count) anomalies in last $SummaryIntervalMinutes min"
        Show-GeistNotification -Title "Network Sentinel" -Message $notif
        Write-Host "`n[+] Network Summary:" -ForegroundColor Yellow
        $SummaryLog | ForEach-Object { Write-Host "  - $_" -ForegroundColor DarkYellow }
        $SummaryLog.Clear()
    } elseif (-not $AttentionOnly) {
        Write-Host "`n[+] No network anomalies detected." -ForegroundColor Green
    }
}
