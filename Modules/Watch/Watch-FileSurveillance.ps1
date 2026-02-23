function Watch-FileSurveillance {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param (
        [ValidateRange(1, 300)]
        [int]$RescanIntervalSeconds = 10,

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [switch]$AttentionOnly,

        [string[]]$CustomPaths,

        [string[]]$ExtensionsOfInterest
    )

    try {
        Write-Host "[*] Starting File Surveillance..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-FileSurveillance [$Category mode]"

        $global:Scriptgeist_FileSurveillanceRunning = $true

        $watchPaths = if ($CustomPaths) {
            $CustomPaths
        } else {
            Get-FileSurveillancePaths
        }

        $extensions = if ($ExtensionsOfInterest) {
            $ExtensionsOfInterest -join '|'
        } else {
            '\.(exe|sh|dll|bat|ps1|js|jar|zip|tar|py|pl|scr|msi|deb|rpm)$'
        }

        $watchers = @()
        $registeredEvents = @()

        foreach ($path in $watchPaths) {
            if (-not (Test-Path $path)) {
                Write-GeistLog -Message "[Warning][$Category] Skipping inaccessible path: $path" -Type "Warning"
                continue
            }

            Write-Host "[+] Watching: $path" -ForegroundColor DarkCyan

            try {
                $watcherResult = Initialize-FileSystemWatcher -Path $path -Category $Category -AttentionOnly:$AttentionOnly -Extensions $extensions
                if ($watcherResult) {
                    $watchers += $watcherResult.Watcher
                    $registeredEvents += $watcherResult.EventIds
                }
            } catch {
                Write-GeistLog -Message "[Warning][$Category] Error setting up watcher for '$path': $($_.Exception.Message)" -Type "Warning"
            }
        }

        Write-Host "[i] FileSurveillance is active. Use Stop-FileSurveillance or Ctrl+C to end." -ForegroundColor Yellow

        while ($global:Scriptgeist_FileSurveillanceRunning) {
            Start-Sleep -Seconds $RescanIntervalSeconds
        }

        Unregister-FileSystemEvents -EventIds $registeredEvents

        Write-GeistLog -Message "Stopped Watch-FileSurveillance [$Category]"
        Write-Host "[x] Watch-FileSurveillance stopped." -ForegroundColor DarkYellow

    } catch {
        $errorMessage = "Critical error in Watch-FileSurveillance: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-FileSurveillancePaths {
    if ($IsWindows) {
        return @(
            "$env:USERPROFILE\Downloads",
            "$env:USERPROFILE\Desktop",
            "$env:TEMP"
        )
    } elseif ($IsLinux -or $IsMacOS) {
        $homePath = $env:HOME
        return @(
            "$homePath/Downloads",
            "$homePath/Desktop",
            "/tmp",
            "/var/tmp"
        )
    }
    return @()
}

function Initialize-FileSystemWatcher {
    param (
        [string]$Path,
        [string]$Category,
        [switch]$AttentionOnly,
        [string]$Extensions
    )

    try {
        $watcher = New-Object System.IO.FileSystemWatcher
        $watcher.Path = $Path
        $watcher.IncludeSubdirectories = $true
        $watcher.EnableRaisingEvents = $true
        $watcher.NotifyFilter = [System.IO.NotifyFilters]'FileName, LastWrite, Size'

        $pathHash = $Path.GetHashCode()
        $eventIds = @()

        $createdAction = {
            $filePath = $Event.SourceEventArgs.FullPath
            if (-not (Test-Path $filePath)) { return }
            if ($using:AttentionOnly -and ($filePath -notmatch $using:Extensions)) { return }

            $msg = "[Alert][$using:Category] New file created: $filePath"
            Write-GeistLog -Message $msg -Type "Alert"
            Show-GeistNotification -Title "File Surveillance" -Message "New file: $(Split-Path $filePath -Leaf)"

            if ($using:Category -eq "Remedial") {
                Invoke-ResponderFor 'Watch-FileSurveillance'
            }
        }

        $changedAction = {
            $filePath = $Event.SourceEventArgs.FullPath
            if (-not (Test-Path $filePath)) { return }
            if ($using:AttentionOnly -and ($filePath -notmatch $using:Extensions)) { return }

            $msg = "[Log][$using:Category] File modified: $filePath"
            Write-GeistLog -Message $msg -Type "Log"
        }

        $deletedAction = {
            $filePath = $Event.SourceEventArgs.FullPath
            if ($using:AttentionOnly -and ($filePath -notmatch $using:Extensions)) { return }

            $msg = "[Alert][$using:Category] File deleted: $filePath"
            Write-GeistLog -Message $msg -Type "Alert"
            Show-GeistNotification -Title "File Deleted" -Message "Deleted: $(Split-Path $filePath -Leaf)"

            if ($using:Category -eq "Remedial") {
                Invoke-ResponderFor 'Watch-FileSurveillance'
            }
        }

        Register-ObjectEvent $watcher Created -SourceIdentifier "FileCreated_$pathHash" -Action $createdAction | Out-Null
        Register-ObjectEvent $watcher Changed -SourceIdentifier "FileChanged_$pathHash" -Action $changedAction | Out-Null
        Register-ObjectEvent $watcher Deleted -SourceIdentifier "FileDeleted_$pathHash" -Action $deletedAction | Out-Null

        $eventIds = @("FileCreated_$pathHash", "FileChanged_$pathHash", "FileDeleted_$pathHash")

        return @{
            Watcher = $watcher
            EventIds = $eventIds
        }
    } catch {
        Write-GeistLog -Message "Failed to initialize watcher for '$Path': $($_.Exception.Message)" -Type "Warning"
        return $null
    }
}

function Unregister-FileSystemEvents {
    param ([string[]]$EventIds)

    foreach ($eventId in $EventIds) {
        try {
            Unregister-Event -SourceIdentifier $eventId -ErrorAction SilentlyContinue
        } catch {
        }
    }
}

function Stop-FileSurveillance {
    $global:Scriptgeist_FileSurveillanceRunning = $false
    Write-Host "[*] File surveillance stopping..." -ForegroundColor Yellow
}
