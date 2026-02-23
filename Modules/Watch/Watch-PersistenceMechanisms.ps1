function Watch-PersistenceMechanisms {
    [CmdletBinding()]
    param (
        [switch]$AttentionOnly,
        [ValidateSet("Passive", "Interactive", "Remedial")]
        [string]$Category = "Passive"
    )

    try {
        Write-Host "[*] Scanning for persistence mechanisms..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-PersistenceMechanisms [$Category]"

        $alerts = [System.Collections.Generic.List[PSCustomObject]]::new()

        if ($IsWindows) {
            $alerts.AddRange(@(Get-WindowsPersistenceMechanisms -Category $Category -AttentionOnly:$AttentionOnly))
        } elseif ($IsLinux -or $IsMacOS) {
            $alerts.AddRange(@(Get-UnixPersistenceMechanisms -Category $Category -AttentionOnly:$AttentionOnly))
        } else {
            Write-Warning "Unsupported platform"
            Write-GeistLog -Message "Unsupported OS in Watch-PersistenceMechanisms" -Type "Warning"
            return $null
        }

        $result = Format-PersistenceResults -Alerts $alerts -Category $Category
        return $result

    } catch {
        $errorMessage = "Critical error in Watch-PersistenceMechanisms: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}

function Get-WindowsPersistenceMechanisms {
    param ([string]$Category, [switch]$AttentionOnly)

    $alerts = @()

    $runKeys = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )

    foreach ($key in $runKeys) {
        try {
            $entries = Get-ItemProperty -Path $key -ErrorAction Stop
            foreach ($name in $entries.PSObject.Properties.Name) {
                if ($name -notmatch "^PS") {
                    $val = $entries.$name
                    $msg = "[Registry Run] $key - $name = $val"
                    $alerts += [PSCustomObject]@{
                        Type = "Registry"
                        Source = $key
                        Entry = $name
                        Value = $val
                        Message = $msg
                    }
                    Submit-Alert -Message $msg -Title "Registry Persistence" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
                }
            }
        } catch {
            Write-GeistLog -Message "Failed to read '$key': $($_.Exception.Message)" -Type "Warning"
        }
    }

    try {
        $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike "\Microsoft*" }
        foreach ($task in $tasks) {
            $msg = "[Scheduled Task] $($task.TaskName) at $($task.TaskPath)"
            $alerts += [PSCustomObject]@{
                Type = "ScheduledTask"
                Source = $task.TaskPath
                Entry = $task.TaskName
                Value = ""
                Message = $msg
            }
            Submit-Alert -Message $msg -Title "Scheduled Task" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
        }
    } catch {
        Write-GeistLog -Message "Error enumerating scheduled tasks: $($_.Exception.Message)" -Type "Warning"
    }

    $startupPath = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    if (Test-Path $startupPath) {
        Get-ChildItem $startupPath -File -ErrorAction SilentlyContinue | ForEach-Object {
            $msg = "[Startup Folder] $($_.FullName)"
            $alerts += [PSCustomObject]@{
                Type = "StartupFolder"
                Source = $startupPath
                Entry = $_.Name
                Value = $_.FullName
                Message = $msg
            }
            Submit-Alert -Message $msg -Title "Startup Folder" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
        }
    }

    try {
        $services = Get-CimInstance -Class Win32_Service -ErrorAction SilentlyContinue
        foreach ($svc in $services) {
            $path = $svc.PathName
            if ($path -match "\\Users\\|\\Temp\\|\\AppData\\|\.bat$|\.vbs$|\.ps1$|\.js$") {
                $msg = "[Service Path] $($svc.Name) ($($svc.DisplayName)) -> $path"
                $alerts += [PSCustomObject]@{
                    Type = "Service"
                    Source = $svc.Name
                    Entry = $svc.DisplayName
                    Value = $path
                    Message = $msg
                }
                Submit-Alert -Message $msg -Title "Suspicious Service Path" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
            }
        }
    } catch {
        Write-GeistLog -Message "Error reading service paths: $($_.Exception.Message)" -Type "Warning"
    }

    return $alerts
}

function Get-UnixPersistenceMechanisms {
    param ([string]$Category, [switch]$AttentionOnly)

    $alerts = @()
    $homePath = $env:HOME

    try {
        $cron = crontab -l 2>$null
        if ($cron) {
            $msg = "[Crontab] User-defined cron entries found"
            $alerts += [PSCustomObject]@{
                Type = "Crontab"
                Source = "crontab"
                Entry = "user"
                Value = $cron
                Message = $msg
            }
            Submit-Alert -Message $msg -Title "Crontab Entry" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
        }
    } catch {
        Write-GeistLog -Message "Error reading crontab: $($_.Exception.Message)" -Type "Warning"
    }

    $autostartPaths = @(
        "$homePath/.config/autostart",
        "/etc/init.d",
        "/etc/systemd/system",
        "$homePath/.bashrc",
        "$homePath/.profile",
        "$homePath/.zshrc"
    )

    foreach ($path in $autostartPaths) {
        if (Test-Path $path) {
            try {
                $items = Get-ChildItem $path -Force -ErrorAction SilentlyContinue
                foreach ($item in $items) {
                    $msg = "[Autostart] $path -> $($item.Name)"
                    $alerts += [PSCustomObject]@{
                        Type = "Autostart"
                        Source = $path
                        Entry = $item.Name
                        Value = $item.FullName
                        Message = $msg
                    }
                    Submit-Alert -Message $msg -Title "Autostart Entry" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
                }
            } catch {
                Write-GeistLog -Message "Error reading '$path': $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    $systemdPaths = @(
        "$homePath/.config/systemd/user",
        "/etc/systemd/system"
    )

    foreach ($path in $systemdPaths) {
        if (Test-Path $path) {
            try {
                $serviceFiles = Get-ChildItem $path -Recurse -Include "*.service" -ErrorAction SilentlyContinue
                foreach ($svc in $serviceFiles) {
                    $lines = Get-Content $svc.FullName -ErrorAction SilentlyContinue
                    foreach ($line in $lines) {
                        if ($line -match "ExecStart\s*=\s*(.+)") {
                            $exec = $Matches[1].Trim()
                            if ($exec -match "/home|/tmp|\.sh|\.py|\.pl") {
                                $msg = "[Systemd] $($svc.Name) -> $exec"
                                $alerts += [PSCustomObject]@{
                                    Type = "Systemd"
                                    Source = $svc.FullName
                                    Entry = $svc.Name
                                    Value = $exec
                                    Message = $msg
                                }
                                Submit-Alert -Message $msg -Title "Systemd Startup" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
                            }
                        }
                    }
                }
            } catch {
                Write-GeistLog -Message "Error scanning systemd in '$path': $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    try {
        $rcLocal = "/etc/rc.local"
        if (Test-Path $rcLocal) {
            $msg = "[RC Local] $rcLocal exists"
            $alerts += [PSCustomObject]@{
                Type = "RC Local"
                Source = $rcLocal
                Entry = "rc.local"
                Value = $rcLocal
                Message = $msg
            }
            Submit-Alert -Message $msg -Title "RC Local" -Responder 'Watch-PersistenceMechanisms' -Category $Category -AttentionOnly:$AttentionOnly
        }
    } catch {
        Write-GeistLog -Message "Error checking rc.local: $($_.Exception.Message)" -Type "Warning"
    }

    return $alerts
}

function Format-PersistenceResults {
    param ($Alerts, [string]$Category)

    if ($Alerts.Count -eq 0) {
        Write-Host "[+] No persistence mechanisms found." -ForegroundColor Green
        Write-GeistLog -Message "No persistence mechanisms found"
        return $null
    }

    Write-Host "[!] Persistence mechanisms found: $($Alerts.Count)" -ForegroundColor Yellow
    Write-GeistLog -Message "Persistence scan completed with $($Alerts.Count) items"

    $Alerts | Format-Table Type, Source, Entry -AutoSize

    Write-GeistLog -Message "Completed Watch-PersistenceMechanisms [$Category]"
    return $Alerts
}
