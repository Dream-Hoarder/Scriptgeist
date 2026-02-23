function Show-GeistNotification {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Title,

        [Parameter(Mandatory)]
        [string]$Message,

        [switch]$Silent
    )

    try {
        Write-GeistLog -Message "[Notify] $Title - $Message" -Type "Notify"

        if ($Silent) {
            return
        }

        if ($IsWindows) {
            Show-WindowsNotification -Title $Title -Message $Message
        } elseif ($IsLinux) {
            Show-LinuxNotification -Title $Title -Message $Message
        } elseif ($IsMacOS) {
            Show-MacOSNotification -Title $Title -Message $Message
        } else {
            Write-Host "[Notification] $Title`n$Message" -ForegroundColor Yellow
        }
    } catch {
        $errorMessage = "Notification failure: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Warning"
        Write-Warning $errorMessage
        Write-Host "[Fallback] $Title`n$Message" -ForegroundColor Yellow
    }
}

function Show-WindowsNotification {
    [CmdletBinding()]
    param (
        [string]$Title,
        [string]$Message
    )

    try {
        if (Get-Module -Name BurntToast -ListAvailable) {
            Import-Module BurntToast -ErrorAction Stop
            New-BurntToastNotification -Text $Title, $Message
        } else {
            Write-Host "[Windows] $Title`n$Message" -ForegroundColor Yellow
        }
    } catch {
        Write-GeistLog -Message "Windows notification failed: $_" -Type "Warning"
        Write-Host "[Windows] $Title`n$Message" -ForegroundColor Yellow
    }
}

function Show-LinuxNotification {
    [CmdletBinding()]
    param (
        [string]$Title,
        [string]$Message
    )

    try {
        if (Get-Command notify-send -ErrorAction SilentlyContinue) {
            $escapedTitle = $Title -replace '"', '\"'
            $escapedMessage = $Message -replace '"', '\"'
            & notify-send "$escapedTitle" "$escapedMessage" 2>$null
        } else {
            Write-Host "[Linux] $Title`n$Message" -ForegroundColor Yellow
        }
    } catch {
        Write-GeistLog -Message "Linux notification failed: $_" -Type "Warning"
        Write-Host "[Linux] $Title`n$Message" -ForegroundColor Yellow
    }
}

function Show-MacOSNotification {
    [CmdletBinding()]
    param (
        [string]$Title,
        [string]$Message
    )

    try {
        if (Get-Command osascript -ErrorAction SilentlyContinue) {
            $escapedTitle = $Title -replace '"', '\"'
            $escapedMessage = $Message -replace '"', '\"'
            $osaScript = "display notification `"$escapedMessage`" with title `"$escapedTitle`""
            & osascript -e $osaScript 2>$null
        } else {
            Write-Host "[macOS] $Title`n$Message" -ForegroundColor Yellow
        }
    } catch {
        Write-GeistLog -Message "macOS notification failed: $_" -Type "Warning"
        Write-Host "[macOS] $Title`n$Message" -ForegroundColor Yellow
    }
}
