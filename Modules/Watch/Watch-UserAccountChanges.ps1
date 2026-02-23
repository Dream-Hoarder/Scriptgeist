function Watch-UserAccountChanges {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [ValidateRange(10, 3600)]
        [int]$PollIntervalSeconds = 60,

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [switch]$AttentionOnly
    )

    try {
        Write-Host "[*] Monitoring user account changes..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-UserAccountChanges daemon [$Category]"

        $global:Scriptgeist_UserMonitorRunning = $true
        $previousUsers = @{}

        $initialUsers = Get-CurrentUsers -Category $Category
        foreach ($user in $initialUsers) {
            $previousUsers[$user.Name] = $user
        }

        while ($global:Scriptgeist_UserMonitorRunning) {
            Start-Sleep -Seconds $PollIntervalSeconds

            try {
                $currentUsers = @{}
                $currentUsersList = Get-CurrentUsers -Category $Category

                foreach ($user in $currentUsersList) {
                    $currentUsers[$user.Name] = $user

                    if (-not $previousUsers.ContainsKey($user.Name)) {
                        $msg = "[$Category] New user account detected: $($user.Name)"
                        Write-GeistLog -Message $msg -Type "Alert"
                        Show-GeistNotification -Title "User Account Change" -Message $msg

                        if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($user.Name, "Take action on new user account")) {
                            Write-GeistLog -Message "[Remedial] Would act on suspicious new account: $($user.Name)" -Type "Warning"
                        }

                        Invoke-ResponderFor 'Watch-UserAccountChanges'
                    }
                }

                foreach ($oldUser in $previousUsers.Keys) {
                    if (-not $currentUsers.ContainsKey($oldUser)) {
                        $msg = "[$Category] User account removed: $oldUser"
                        Write-GeistLog -Message $msg -Type "Alert"
                        Show-GeistNotification -Title "User Account Removed" -Message $msg

                        if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($oldUser, "Review account removal")) {
                            Write-GeistLog -Message "[Remedial] Would investigate removal of user: $oldUser" -Type "Warning"
                        }

                        Invoke-ResponderFor 'Watch-UserAccountChanges'
                    }
                }

                $previousUsers = $currentUsers
            } catch {
                Write-GeistLog -Message "[Warning][$Category] Error during user account monitoring loop: $($_.Exception.Message)" -Type "Warning"
            }
        }

        Write-GeistLog -Message "Stopped Watch-UserAccountChanges daemon [$Category]"
        Write-Host "[x] Watch-UserAccountChanges stopped." -ForegroundColor Yellow

    } catch {
        $errorMessage = "Critical error in Watch-UserAccountChanges: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-CurrentUsers {
    param ([string]$Category)

    $users = @()

    try {
        if ($IsWindows) {
            $users = Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Name       = $_.Name
                    Enabled    = $_.Enabled
                    LastChange = $_.PasswordLastSet
                    SID        = $_.SID.Value
                }
            }
        } elseif ($IsLinux -or $IsMacOS) {
            $passwdContent = Get-Content /etc/passwd -ErrorAction SilentlyContinue
            $users = $passwdContent | Where-Object { $_ -match "^([^:]+):" } | ForEach-Object {
                $parts = $_.Split(":")
                [PSCustomObject]@{
                    Name  = $parts[0]
                    UID   = $parts[2]
                    GID   = $parts[3]
                    Home  = $parts[5]
                    Shell = $parts[6]
                }
            }
        }
    } catch {
        Write-GeistLog -Message "[Warning][$Category] Error getting user list: $($_.Exception.Message)" -Type "Warning"
    }

    return $users
}

function Stop-UserAccountChanges {
    $global:Scriptgeist_UserMonitorRunning = $false
    Write-Host "[*] User account monitoring stopping..." -ForegroundColor Yellow
}
