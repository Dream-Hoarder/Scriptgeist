function Write-GeistLog {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet("Info", "Warning", "Error", "Alert", "Log", "Notify")]
        [string]$Type = "Info"
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logLine = "[$timestamp] [$Type] $Message"

    try {
        $logDir = if ($PSScriptRoot -and (Test-Path $PSScriptRoot)) {
            $rootPath = $PSScriptRoot -replace '[/\\]Modules([/\\].*)?$', ''
            Join-Path $rootPath 'Logs'
        } elseif ($env:SCRIPTGEIST_LOG_PATH) {
            $env:SCRIPTGEIST_LOG_PATH
        } else {
            $homePath = if ($IsWindows) { $env:USERPROFILE } else { $env:HOME }
            Join-Path $homePath '.scriptgeist' 'Logs'
        }

        if (-not (Test-Path $logDir)) {
            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        }

        $logFile = Join-Path -Path $logDir -ChildPath "Scriptgeist.log"

        $logLine | Out-File -FilePath $logFile -Encoding UTF8 -Append

        if ($Type -eq 'Error' -or $Type -eq 'Alert') {
            Write-Verbose "[GeistLog] $logLine"
        }
    } catch {
        $errorMessage = "Failed to write to Scriptgeist log: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-Warning "$errorMessage`nStack Trace: $stackTrace"
        Write-Host "[Offline Log] $logLine" -ForegroundColor DarkYellow
    }
}
