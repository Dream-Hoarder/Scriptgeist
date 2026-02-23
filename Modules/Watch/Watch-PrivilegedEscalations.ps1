function Watch-PrivilegedEscalations {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [switch]$AttentionOnly,
        [ValidateSet("Passive", "Interactive", "Remedial")]
        [string]$Category = "Passive"
    )

    try {
        Write-Host "[*] Checking for privileged escalation attempts..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-PrivilegedEscalations [$Category]"

        $alerts = [System.Collections.Generic.List[PSCustomObject]]::new()

        if ($IsWindows) {
            $alerts.AddRange(@(Get-WindowsPrivilegeEscalations -Category $Category -AttentionOnly:$AttentionOnly))
        } elseif ($IsLinux -or $IsMacOS) {
            $alerts.AddRange(@(Get-UnixPrivilegeEscalations -Category $Category -AttentionOnly:$AttentionOnly))
        } else {
            Write-Warning "Unsupported platform"
            Write-GeistLog -Message "Unsupported OS in Watch-PrivilegedEscalations" -Type "Warning"
            return $null
        }

        $result = Format-PrivilegeEscalationResults -Alerts $alerts -Category $Category
        return $result

    } catch {
        $errorMessage = "Critical error in Watch-PrivilegedEscalations: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}

function Get-WindowsPrivilegeEscalations {
    param ([string]$Category, [switch]$AttentionOnly)

    $alerts = @()

    try {
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
        foreach ($member in $admins) {
            $msg = "[Admin Group] $($member.Name) ($($member.ObjectClass)) is a member of Administrators"
            $alerts += [PSCustomObject]@{
                Type = "AdminGroup"
                Source = "Administrators"
                Entry = $member.Name
                Value = $member.ObjectClass
                Message = $msg
            }
        }
    } catch {
        Write-GeistLog -Message "Failed to enumerate local administrators: $($_.Exception.Message)" -Type "Warning"
    }

    try {
        $privs = whoami /priv 2>&1
        foreach ($line in $privs) {
            if ($line -match "Se(Debug|Impersonate|TakeOwnership|AssignPrimaryToken)Privilege") {
                $msg = "[Token Privilege] $line"
                $alerts += [PSCustomObject]@{
                    Type = "TokenPrivilege"
                    Source = "whoami"
                    Entry = $Matches[1]
                    Value = $line
                    Message = $msg
                }
            }
        }
    } catch {
        Write-GeistLog -Message "Error querying privileges: $($_.Exception.Message)" -Type "Warning"
    }

    try {
        $events = Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4672)]]" -MaxEvents 10 -ErrorAction SilentlyContinue
        foreach ($event in $events) {
            $msg = "[UAC Elevation] $($event.TimeCreated)"
            $alerts += [PSCustomObject]@{
                Type = "UAC Elevation"
                Source = "Security Log"
                Entry = "EventID 4672"
                Value = $event.TimeCreated.ToString()
                Message = $msg
            }
        }
    } catch {
        Write-GeistLog -Message "Error reading Security logs: $($_.Exception.Message)" -Type "Warning"
    }

    try {
        $uacStatus = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
        if ($uacStatus.EnableLUA -eq 0) {
            $msg = "[UAC Disabled] User Account Control is disabled"
            $alerts += [PSCustomObject]@{
                Type = "UAC Disabled"
                Source = "Registry"
                Entry = "EnableLUA"
                Value = "0"
                Message = $msg
            }
        }
    } catch {
        Write-GeistLog -Message "Error checking UAC status: $($_.Exception.Message)" -Type "Warning"
    }

    return $alerts
}

function Get-UnixPrivilegeEscalations {
    param ([string]$Category, [switch]$AttentionOnly)

    $alerts = @()

    $sudoFiles = @("/etc/sudoers", "/etc/sudoers.d")
    foreach ($file in $sudoFiles) {
        if (Test-Path $file) {
            try {
                if (Test-Path -PathType Leaf $file) {
                    $content = Get-Content $file -ErrorAction SilentlyContinue
                    foreach ($line in $content) {
                        if ($line -match "ALL\s*=\s*\(ALL\)" -and $line -notmatch "^#") {
                            $msg = "[Sudoers] $file -> $line"
                            $alerts += [PSCustomObject]@{
                                Type = "Sudoers"
                                Source = $file
                                Entry = "sudo"
                                Value = $line
                                Message = $msg
                            }
                        }
                    }
                } else {
                    $files = Get-ChildItem $file -ErrorAction SilentlyContinue
                    foreach ($f in $files) {
                        $content = Get-Content $f.FullName -ErrorAction SilentlyContinue
                        foreach ($line in $content) {
                            if ($line -match "ALL\s*=\s*\(ALL\)" -and $line -notmatch "^#") {
                                $msg = "[Sudoers] $($f.FullName) -> $line"
                                $alerts += [PSCustomObject]@{
                                    Type = "Sudoers"
                                    Source = $f.FullName
                                    Entry = "sudo"
                                    Value = $line
                                    Message = $msg
                                }
                            }
                        }
                    }
                }
            } catch {
                Write-GeistLog -Message "Error reading '$file': $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    try {
        $groups = id 2>$null
        if ($groups -match "sudo|wheel|root") {
            $msg = "[Group Privilege] User is in privileged group"
            $alerts += [PSCustomObject]@{
                Type = "GroupPrivilege"
                Source = "id"
                Entry = "groups"
                Value = $groups
                Message = $msg
            }
        }
    } catch {
        Write-GeistLog -Message "Error querying groups: $($_.Exception.Message)" -Type "Warning"
    }

    try {
        $suidFiles = find /usr -perm -4000 -type f 2>/dev/null
        foreach ($f in $suidFiles) {
            if ($f -match "nmap|vim|find|bash|less|more|nano|cp|mv") {
                $msg = "[SUID Binary] Potentially exploitable: $f"
                $alerts += [PSCustomObject]@{
                    Type = "SUID"
                    Source = $f
                    Entry = "suid"
                    Value = $f
                    Message = $msg
                }
            }
        }
    } catch {
        Write-GeistLog -Message "Error finding SUID binaries: $($_.Exception.Message)" -Type "Warning"
    }

    $logFiles = @("/var/log/auth.log", "/var/log/secure", "/var/log/system.log")
    foreach ($log in $logFiles) {
        if (Test-Path $log) {
            try {
                $lines = Get-Content $log -Tail 100 -ErrorAction SilentlyContinue
                foreach ($line in $lines) {
                    if ($line -match "sudo.*COMMAND|su\s|pam_unix.*root") {
                        $msg = "[Privileged Action] $line"
                        $alerts += [PSCustomObject]@{
                            Type = "PrivilegedAction"
                            Source = $log
                            Entry = "log"
                            Value = $line
                            Message = $msg
                        }
                    }
                }
            } catch {
                Write-GeistLog -Message "Error reading '$log': $($_.Exception.Message)" -Type "Warning"
            }
        }
    }

    return $alerts
}

function Format-PrivilegeEscalationResults {
    param ($Alerts, [string]$Category)

    foreach ($alert in $Alerts) {
        Submit-Alert -Message $alert.Message -Source Watch-PrivilegedEscalations -Category $Category -AttentionOnly:$($Category -eq 'Remedial')
    }

    if ($Alerts.Count -eq 0) {
        Write-Host "[+] No privileged escalation attempts detected." -ForegroundColor Green
        Write-GeistLog -Message "No escalation attempts found"
        return $null
    }

    Write-Host "[!] $($Alerts.Count) privileged escalation event(s) detected." -ForegroundColor Yellow
    Write-GeistLog -Message "Completed Watch-PrivilegedEscalations with $($Alerts.Count) alerts"

    $Alerts | Format-Table Type, Source, Entry -AutoSize

    return $Alerts
}
