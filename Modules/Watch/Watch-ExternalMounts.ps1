function Watch-ExternalMounts {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [ValidateRange(5, 300)]
        [int]$PollIntervalSeconds = 30,

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [switch]$AttentionOnly
    )

    try {
        Write-Host "[*] Monitoring for external/removable device mounts..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-ExternalMounts daemon [$Category]"

        $global:Scriptgeist_MountMonitorRunning = $true
        $knownVolumes = @{}

        $volumes = Get-ExternalVolumes -Category $Category
        foreach ($vol in $volumes) {
            $knownVolumes[$vol.Name] = $vol
        }

        while ($global:Scriptgeist_MountMonitorRunning) {
            Start-Sleep -Seconds $PollIntervalSeconds

            try {
                $currentVolumes = @{}
                $currentVolList = Get-ExternalVolumes -Category $Category

                foreach ($vol in $currentVolList) {
                    $currentVolumes[$vol.Name] = $vol

                    if (-not $knownVolumes.ContainsKey($vol.Name)) {
                        $msg = "[$Category] New external device mounted: $($vol.Name) [$($vol.Volume)]"
                        if (-not $AttentionOnly) {
                            Write-GeistLog -Message $msg -Type "Alert"
                            Show-GeistNotification -Title "External Mount Detected" -Message $msg
                        }

                        if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($vol.Name, "Remedial action for unauthorized mount")) {
                            Write-GeistLog -Message "[Remedial] Would attempt to unmount or restrict device: $($vol.Name)" -Type "Warning"
                        }

                        Invoke-ResponderFor 'Watch-ExternalMounts'
                    }
                }

                foreach ($known in $knownVolumes.Keys) {
                    if (-not $currentVolumes.ContainsKey($known)) {
                        $msg = "[$Category] External device removed: $known"
                        if (-not $AttentionOnly) {
                            Write-GeistLog -Message $msg -Type "Log"
                            Show-GeistNotification -Title "Device Unmounted" -Message $msg
                        }
                    }
                }

                $knownVolumes = $currentVolumes
            } catch {
                Write-GeistLog -Message "[Warning][$Category] Error during external mount monitoring: $($_.Exception.Message)" -Type "Warning"
            }
        }

        Write-GeistLog -Message "Stopped Watch-ExternalMounts daemon [$Category]"
        Write-Host "[x] Watch-ExternalMounts stopped." -ForegroundColor Yellow

    } catch {
        $errorMessage = "Critical error in Watch-ExternalMounts: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-ExternalVolumes {
    param ([string]$Category)

    $volumes = @()

    try {
        if ($IsWindows) {
            $volumes = Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object {
                $_.DriveType -in 2, 3
            } | ForEach-Object {
                [PSCustomObject]@{
                    Name       = $_.DeviceID
                    Volume     = $_.VolumeName
                    Type       = $_.DriveType
                    FileSystem = $_.FileSystem
                }
            }
        } elseif ($IsLinux) {
            $lsblkOutput = lsblk -J 2>$null
            if ($lsblkOutput) {
                $devices = $lsblkOutput | ConvertFrom-Json | Select-Object -ExpandProperty blockdevices
                $volumes = $devices | Where-Object {
                    $_.rm -eq $true -and $_.mountpoint
                } | ForEach-Object {
                    [PSCustomObject]@{
                        Name       = $_.name
                        Volume     = $_.mountpoint
                        Type       = "Removable"
                        FileSystem = $_.fstype
                    }
                }
            }
        } elseif ($IsMacOS) {
            $diskutilOutput = diskutil list 2>$null
            $volumes = $diskutilOutput | Select-String '/dev/disk[0-9]s[0-9]' | ForEach-Object {
                $line = $_.Line.Trim()
                if ($line -match "(/dev/disk\S+)") {
                    [PSCustomObject]@{
                        Name       = $Matches[1]
                        Volume     = "Unknown"
                        Type       = "Removable"
                        FileSystem = "Unknown"
                    }
                }
            }
        }
    } catch {
        Write-GeistLog -Message "[Warning][$Category] Failed to get external volumes: $($_.Exception.Message)" -Type "Warning"
    }

    return $volumes
}

function Stop-ExternalMounts {
    $global:Scriptgeist_MountMonitorRunning = $false
    Write-Host "[*] External mount monitoring stopping..." -ForegroundColor Yellow
}
