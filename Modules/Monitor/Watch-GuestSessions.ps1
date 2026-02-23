function Watch-GuestSessions {
    [CmdletBinding()]
    param (
        [ValidateRange(5, 300)]
        [int]$CheckIntervalSeconds = 30,

        [string[]]$GuestPatterns
    )

    try {
        Write-Host "[*] Watching for guest or low-privilege sessions..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-GuestSessions"

        $global:Scriptgeist_GuestSessionsRunning = $true
        $previousSessions = @()

        $guestPattern = if ($GuestPatterns) {
            $GuestPatterns -join '|'
        } else {
            'guest|visitor|test|demo|temp|anonymous'
        }

        while ($global:Scriptgeist_GuestSessionsRunning) {
            try {
                $currentSessions = @(Get-ActiveSessions)

                $newGuests = $currentSessions | Where-Object {
                    ($_ -match $guestPattern) -and ($_ -notin $previousSessions)
                }

                foreach ($user in $newGuests) {
                    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    $msg = "Guest session detected: $user at $timestamp"
                    Write-GeistLog -Message $msg -Type "Alert"
                    Show-GeistNotification -Title "Scriptgeist Alert" -Message $msg
                    Invoke-ResponderFor 'Watch-GuestSessions'
                }

                $previousSessions = $currentSessions
                Start-Sleep -Seconds $CheckIntervalSeconds
            } catch {
                Write-GeistLog -Message "Error in Watch-GuestSessions: $($_.Exception.Message)" -Type "Error"
            }
        }

        Write-Host "[x] Watch-GuestSessions stopped." -ForegroundColor Yellow
        Write-GeistLog -Message "Stopped Watch-GuestSessions"

    } catch {
        $errorMessage = "Critical error in Watch-GuestSessions: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
    }
}

function Get-ActiveSessions {
    $sessions = @()

    try {
        if ($IsWindows) {
            $queryOutput = query user 2>$null
            if ($queryOutput) {
                foreach ($line in $queryOutput) {
                    $cleanedLine = $line -replace "\s{2,}", ","
                    if ($cleanedLine -match "^>?\s*(\w+)") {
                        $user = $Matches[1]
                        if ($user -and $user -ne "USERNAME") {
                            $sessions += $user
                        }
                    }
                }
            }
        } elseif ($IsLinux -or $IsMacOS) {
            $whoOutput = who 2>$null
            foreach ($line in $whoOutput) {
                $user = ($line -split '\s+')[0]
                if ($user) {
                    $sessions += $user
                }
            }
        }
    } catch {
        Write-GeistLog -Message "Error getting active sessions: $($_.Exception.Message)" -Type "Warning"
    }

    return $sessions | Select-Object -Unique
}

function Stop-GuestSessions {
    $global:Scriptgeist_GuestSessionsRunning = $false
    Write-Host "[*] Guest session monitoring stopping..." -ForegroundColor Yellow
}
