function Get-SystemLogs {
    [CmdletBinding()]
    param (
        [ValidateRange(1, 1440)]
        [int]$SinceMinutes = 30,

        [ValidateSet('System', 'Application', 'Security', 'Auth', 'Syslog', 'All')]
        [string]$LogType = 'All',

        [ValidateRange(1, 10000)]
        [int]$MaxEvents = 100,

        [switch]$IncludeDetails
    )

    try {
        Write-Host "[*] Retrieving system logs..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Get-SystemLogs [Last $SinceMinutes minutes, Type: $LogType]"

        $cutoffTime = (Get-Date).AddMinutes(-$SinceMinutes)
        $logs = [System.Collections.Generic.List[PSCustomObject]]::new()

        if ($IsWindows) {
            $result = Get-WindowsSystemLogs -LogType $LogType -CutoffTime $cutoffTime -MaxEvents $MaxEvents -IncludeDetails:$IncludeDetails
            if ($result) { $logs.AddRange($result) }
        } elseif ($IsLinux) {
            $result = Get-LinuxSystemLogs -LogType $LogType -SinceMinutes $SinceMinutes -MaxEvents $MaxEvents
            if ($result) { $logs.AddRange($result) }
        } elseif ($IsMacOS) {
            $result = Get-MacOSSystemLogs -LogType $LogType -SinceMinutes $SinceMinutes -MaxEvents $MaxEvents
            if ($result) { $logs.AddRange($result) }
        } else {
            Write-Warning "Unsupported platform"
            Write-GeistLog -Message "Unsupported OS in Get-SystemLogs" -Type "Warning"
            return $null
        }

        if ($logs.Count -eq 0) {
            Write-Host "[!] No log entries found." -ForegroundColor Yellow
            Write-GeistLog -Message "No system logs found in the last $SinceMinutes minutes"
            return $null
        }

        Write-Host "[+] Retrieved $($logs.Count) log entries." -ForegroundColor Green
        Write-GeistLog -Message "Retrieved $($logs.Count) system log entries"

        return $logs | Sort-Object Timestamp -Descending

    } catch {
        $errorMessage = "Error in Get-SystemLogs: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}

function Get-WindowsSystemLogs {
    [CmdletBinding()]
    param (
        [string]$LogType,
        [datetime]$CutoffTime,
        [int]$MaxEvents,
        [switch]$IncludeDetails
    )

    $logs = [System.Collections.Generic.List[PSCustomObject]]::new()

    $logNames = switch ($LogType) {
        'System' { @('System') }
        'Application' { @('Application') }
        'Security' { @('Security') }
        'All' { @('System', 'Application', 'Security') }
        default { @('System') }
    }

    foreach ($logName in $logNames) {
        try {
            $events = Get-WinEvent -FilterHashtable @{
                LogName   = $logName
                StartTime = $CutoffTime
            } -MaxEvents $MaxEvents -ErrorAction Stop

            foreach ($event in $events) {
                $entry = [PSCustomObject]@{
                    Timestamp = $event.TimeCreated
                    LogName   = $logName
                    EventId   = $event.Id
                    Level     = $event.LevelDisplayName
                    Provider  = $event.ProviderName
                    Message   = $event.Message
                    Computer  = $event.MachineName
                }

                if ($IncludeDetails) {
                    $entry | Add-Member -MemberType NoteProperty -Name 'Details' -Value $event.Properties
                }

                $logs.Add($entry)
            }
        } catch {
            Write-GeistLog -Message "Failed to read Windows log '$logName': $($_.Exception.Message)" -Type "Warning"
        }
    }

    return $logs
}

function Get-LinuxSystemLogs {
    [CmdletBinding()]
    param (
        [string]$LogType,
        [int]$SinceMinutes,
        [int]$MaxEvents
    )

    $logs = [System.Collections.Generic.List[PSCustomObject]]::new()

    $logPaths = switch ($LogType) {
        'Auth' { @('/var/log/auth.log') }
        'Syslog' { @('/var/log/syslog') }
        'All' { @('/var/log/syslog', '/var/log/auth.log', '/var/log/messages') }
        default { @('/var/log/syslog') }
    }

    foreach ($logPath in $logPaths) {
        if (-not (Test-Path $logPath)) { continue }

        try {
            $lines = Get-Content $logPath -Tail $MaxEvents -ErrorAction SilentlyContinue

            foreach ($line in $lines) {
                $parsed = Parse-LinuxLogLine -Line $line -LogPath $logPath
                if ($parsed) { $logs.Add($parsed) }
            }
        } catch {
            Write-GeistLog -Message "Failed to read Linux log '$logPath': $($_.Exception.Message)" -Type "Warning"
        }
    }

    if (Get-Command journalctl -ErrorAction SilentlyContinue) {
        try {
            $journalLogs = journalctl --since "$SinceMinutes minutes ago" -n $MaxEvents --no-pager 2>$null
            foreach ($line in $journalLogs) {
                $parsed = Parse-LinuxLogLine -Line $line -LogPath 'journalctl'
                if ($parsed) { $logs.Add($parsed) }
            }
        } catch {
            Write-GeistLog -Message "Failed to read journalctl: $($_.Exception.Message)" -Type "Warning"
        }
    }

    return $logs
}

function Get-MacOSSystemLogs {
    [CmdletBinding()]
    param (
        [string]$LogType,
        [int]$SinceMinutes,
        [int]$MaxEvents
    )

    $logs = [System.Collections.Generic.List[PSCustomObject]]::new()

    $logPaths = @('/var/log/system.log', '/var/log/auth.log')

    foreach ($logPath in $logPaths) {
        if (-not (Test-Path $logPath)) { continue }

        try {
            $lines = Get-Content $logPath -Tail $MaxEvents -ErrorAction SilentlyContinue

            foreach ($line in $lines) {
                $entry = [PSCustomObject]@{
                    Timestamp = (Get-Date).ToString()
                    LogName   = $logPath
                    Message   = $line
                    Level     = if ($line -match 'error|fail') { 'Error' } elseif ($line -match 'warn') { 'Warning' } else { 'Info' }
                }
                $logs.Add($entry)
            }
        } catch {
            Write-GeistLog -Message "Failed to read macOS log '$logPath': $($_.Exception.Message)" -Type "Warning"
        }
    }

    if (Get-Command log -ErrorAction SilentlyContinue) {
        try {
            $macLogs = log show --last "${SinceMinutes}m" --style compact 2>$null | Select-Object -First $MaxEvents
            foreach ($line in $macLogs) {
                $entry = [PSCustomObject]@{
                    Timestamp = (Get-Date).ToString()
                    LogName   = 'macOS Unified Logging'
                    Message   = $line
                    Level     = 'Info'
                }
                $logs.Add($entry)
            }
        } catch {
            Write-GeistLog -Message "Failed to read macOS unified logs: $($_.Exception.Message)" -Type "Warning"
        }
    }

    return $logs
}

function Parse-LinuxLogLine {
    param (
        [string]$Line,
        [string]$LogPath
    )

    if ($Line -match '^(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s*(.*)$') {
        $message = $Matches[4]
        return [PSCustomObject]@{
            Timestamp = $Matches[1]
            LogName   = $LogPath
            Process   = $Matches[3]
            Hostname  = $Matches[2]
            Message   = $message
            Level     = if ($message -match 'error|fail|critical') { 'Error' } elseif ($message -match 'warn') { 'Warning' } else { 'Info' }
        }
    }
    return $null
}
