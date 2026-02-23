function Watch-LogReplicator {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [string]$LogDir,

        [ValidateRange(10, 3600)]
        [int]$IntervalSeconds = 30,

        [switch]$EnableNotifications,

        [switch]$AttentionOnly,

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive'
    )

    try {
        $resolvedLogDir = if ($LogDir) {
            $LogDir
        } else {
            $rootPath = if ($PSScriptRoot) {
                $PSScriptRoot -replace '[/\\]Modules([/\\].*)?$', ''
            } else {
                $pwd.Path
            }
            Join-Path $rootPath 'Logs'
        }

        Write-Host "[*] Scriptgeist Log Replicator engaged..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-LogReplicator daemon [$Category] - Monitoring: $resolvedLogDir"

        $global:Scriptgeist_LogReplicatorRunning = $true
        $prevHashes = @{}

        while ($global:Scriptgeist_LogReplicatorRunning) {
            try {
                if (-not (Test-Path $resolvedLogDir)) {
                    Start-Sleep -Seconds $IntervalSeconds
                    continue
                }

                $logFiles = Get-ChildItem -Path $resolvedLogDir -Filter *.log -File -Recurse -ErrorAction SilentlyContinue

                foreach ($log in $logFiles) {
                    $hash = (Get-FileHash -Path $log.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash

                    if (-not $prevHashes.ContainsKey($log.FullName) -or $prevHashes[$log.FullName] -ne $hash) {
                        $prevHashes[$log.FullName] = $hash

                        $archiveResult = Invoke-LogArchive -LogFile $log -LogDir $resolvedLogDir -Category $Category -EnableNotifications:$EnableNotifications -AttentionOnly:$AttentionOnly

                        if ($archiveResult -and $Category -eq 'Remedial') {
                            Write-GeistLog -Message "[Remedial] Would initiate upload or vault storage for: $archiveResult" -Type "Info"
                            Invoke-ResponderFor 'Watch-LogReplicator'
                        }
                    }
                }

                Start-Sleep -Seconds $IntervalSeconds
            } catch {
                Write-GeistLog -Message "[Error][$Category] Error in Watch-LogReplicator loop: $($_.Exception.Message)" -Type "Error"
            }
        }

        Write-GeistLog -Message "Stopped Watch-LogReplicator daemon [$Category]"
        Write-Host "[x] Log replicator stopped." -ForegroundColor Yellow

    } catch {
        $errorMessage = "Critical error in Watch-LogReplicator: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Invoke-LogArchive {
    param (
        [System.IO.FileInfo]$LogFile,
        [string]$LogDir,
        [string]$Category,
        [switch]$EnableNotifications,
        [switch]$AttentionOnly
    )

    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $platformTag = if ($IsWindows) { "win" } elseif ($IsLinux) { "linux" } elseif ($IsMacOS) { "mac" } else { "unknown" }
    $archiveName = "LogCopy_${platformTag}_$timestamp.zip"
    $archivePath = Join-Path $LogDir $archiveName

    try {
        if ($IsWindows) {
            Compress-Archive -Path $LogFile.FullName -DestinationPath $archivePath -Force -ErrorAction Stop
        } elseif ($IsLinux -or $IsMacOS) {
            Push-Location $LogFile.DirectoryName
            & zip -j -q "$archivePath" "$($LogFile.Name)" 2>$null
            Pop-Location
        }

        Write-GeistLog -Message "[$Category] Archived modified log: $($LogFile.Name) -> $archiveName" -Type "Info"

        if ($EnableNotifications -and -not $AttentionOnly) {
            Show-GeistNotification -Title "Log Archive Created" -Message "Backup saved: $archiveName"
        }

        return $archivePath
    } catch {
        Write-GeistLog -Message "[Warning][$Category] Compression failed for $($LogFile.Name): $($_.Exception.Message)" -Type "Warning"
        return $null
    }
}

function Stop-LogReplicator {
    $global:Scriptgeist_LogReplicatorRunning = $false
    Write-Host "[*] Log replicator stopping..." -ForegroundColor Yellow
}
