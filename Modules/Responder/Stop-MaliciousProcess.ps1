function Stop-MaliciousProcess {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'ByName')]
        [ValidateNotNullOrEmpty()]
        [string]$ProcessName,

        [Parameter(Mandatory, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [int]$ProcessId,

        [switch]$Force
    )

    try {
        Write-GeistLog -Message "Attempting to terminate process: $(if ($ProcessName) { $ProcessName } else { "PID $ProcessId" })"

        $process = if ($ProcessName) {
            Get-Process -Name $ProcessName -ErrorAction Stop
        } else {
            Get-Process -Id $ProcessId -ErrorAction Stop
        }

        if (-not $process) {
            Write-GeistLog -Message "Process not found" -Type "Warning"
            return $false
        }

        $processInfo = "$($process.ProcessName) (PID: $($process.Id))"
        $action = "Terminate"

        if ($PSCmdlet.ShouldProcess("Process: $processInfo", $action)) {
            $process | Stop-Process -Force:$Force -ErrorAction Stop
            Write-GeistLog -Message "Terminated process: $processInfo" -Type "Response"
            Write-Host "[+] Terminated process: $processInfo" -ForegroundColor Yellow
            return $true
        }

        return $false

    } catch {
        $errorMessage = "Failed to terminate process: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Warning"
        Write-Warning $errorMessage
        return $false
    }
}
