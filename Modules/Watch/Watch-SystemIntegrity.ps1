function Watch-SystemIntegrity {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [ValidateRange(1, 60)]
        [int]$RescanIntervalMinutes = 10,

        [switch]$AttentionOnly,

        [ValidateSet("Passive", "Interactive", "Remedial")]
        [string]$Category = "Passive",

        [string[]]$CustomPaths,

        [switch]$SkipInitialScan
    )

    try {
        Write-Host "[*] Monitoring system file integrity..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-SystemIntegrity [$Category]"

        $global:Scriptgeist_SystemIntegrityRunning = $true

        $pathsToWatch = if ($CustomPaths) {
            $CustomPaths
        } else {
            Get-SystemIntegrityPaths
        }

        $accessiblePaths = Test-AccessiblePaths -Paths $pathsToWatch -Category $Category

        if ($accessiblePaths.Count -eq 0) {
            Write-Warning "No accessible paths found. Try running as admin/root."
            Show-GeistNotification -Title "Scriptgeist Notice" -Message "System integrity scan limited. Use admin/root."
            Write-GeistLog -Message "[Warning][$Category] No accessible paths for system integrity scan" -Type "Warning"
            return
        }

        $fileHashes = if (-not $SkipInitialScan) {
            Initialize-FileHashSnapshot -Paths $accessiblePaths -Category $Category
        } else {
            @{}
        }

        Write-GeistLog -Message "[$Category] Initial hash snapshot contains $($fileHashes.Count) files."

        while ($global:Scriptgeist_SystemIntegrityRunning) {
            Start-Sleep -Seconds ($RescanIntervalMinutes * 60)
            Write-Host "`n[Scan][$Category] Rechecking integrity at $(Get-Date -Format 'HH:mm:ss')" -ForegroundColor Gray

            $fileHashes = Invoke-IntegrityRescan -Paths $accessiblePaths -FileHashes $fileHashes -Category $Category -AttentionOnly:$AttentionOnly
        }

        Write-GeistLog -Message "Stopped Watch-SystemIntegrity [$Category]"
        Write-Host "[x] Watch-SystemIntegrity stopped." -ForegroundColor Yellow

    } catch {
        $errorMessage = "Critical error in Watch-SystemIntegrity: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-SystemIntegrityPaths {
    if ($IsWindows) {
        return @(
            "C:\Windows\System32",
            "C:\Windows\System32\drivers",
            "C:\Windows\SysWOW64"
        )
    } elseif ($IsLinux) {
        return @(
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/etc",
            "/lib",
            "/lib64"
        )
    } elseif ($IsMacOS) {
        return @(
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/etc",
            "/System/Library/CoreServices"
        )
    }

    return @()
}

function Test-AccessiblePaths {
    param (
        [string[]]$Paths,
        [string]$Category
    )

    $accessiblePaths = @()

    foreach ($path in $Paths) {
        if (-not (Test-Path $path)) { continue }

        try {
            Get-ChildItem $path -Recurse -ErrorAction Stop | Select-Object -First 1 | Out-Null
            $accessiblePaths += $path
        } catch {
            Write-Warning "Skipping protected path: $path"
            Write-GeistLog -Message "[Warning][$Category] Skipped protected path: $path" -Type "Warning"
        }
    }

    return $accessiblePaths
}

function Initialize-FileHashSnapshot {
    param (
        [string[]]$Paths,
        [string]$Category
    )

    $fileHashes = @{}

    foreach ($path in $Paths) {
        Get-ChildItem $path -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $hash = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction Stop
                $fileHashes[$hash.Path] = @{
                    Hash = $hash.Hash
                    LastWriteTime = $_.LastWriteTimeUtc
                    Length = $_.Length
                }
            } catch {
                Write-GeistLog -Message "[Warning][$Category] Hash error for $($_.FullName): $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    return $fileHashes
}

function Invoke-IntegrityRescan {
    param (
        [string[]]$Paths,
        [hashtable]$FileHashes,
        [string]$Category,
        [switch]$AttentionOnly
    )

    foreach ($path in $Paths) {
        Get-ChildItem $path -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $hash = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction Stop
                $pathKey = $hash.Path

                if ($FileHashes.ContainsKey($pathKey)) {
                    $existing = $FileHashes[$pathKey]

                    if ($existing.Hash -ne $hash.Hash) {
                        $msg = "[$Category] Integrity violation: $pathKey changed"
                        Submit-Alert -Message $msg -Source "Watch-SystemIntegrity" -Category $Category -Attention:$AttentionOnly -ShouldProcess
                    }

                    $FileHashes[$pathKey] = @{
                        Hash = $hash.Hash
                        LastWriteTime = $_.LastWriteTimeUtc
                        Length = $_.Length
                    }
                } else {
                    $msg = "[$Category] New system file detected: $pathKey"
                    Submit-Alert -Message $msg -Source "Watch-SystemIntegrity" -Category $Category -Attention:$AttentionOnly

                    $FileHashes[$pathKey] = @{
                        Hash = $hash.Hash
                        LastWriteTime = $_.LastWriteTimeUtc
                        Length = $_.Length
                    }
                }
            } catch {
                Write-GeistLog -Message "[Warning][$Category] Hashing error during rescan: $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    return $FileHashes
}

function Stop-SystemIntegrity {
    $global:Scriptgeist_SystemIntegrityRunning = $false
    Write-Host "[*] System integrity monitoring stopping..." -ForegroundColor Yellow
}
