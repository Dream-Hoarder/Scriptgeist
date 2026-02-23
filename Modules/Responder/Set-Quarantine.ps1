function Set-Quarantine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$FilePath,

        [string]$QuarantinePath
    )

    try {
        $quarantineDir = if ($QuarantinePath) {
            $QuarantinePath
        } else {
            $rootPath = if ($PSScriptRoot) {
                $PSScriptRoot -replace '[/\\]Modules([/\\].*)?$', ''
            } else {
                $pwd.Path
            }
            Join-Path $rootPath 'Logs' 'Quarantine'
        }

        if (-not (Test-Path $FilePath)) {
            Write-GeistLog -Message "Target file does not exist: $FilePath" -Type "Error"
            Write-Warning "File not found: $FilePath"
            return $false
        }

        if (-not (Test-Path $quarantineDir)) {
            try {
                New-Item -Path $quarantineDir -ItemType Directory -Force | Out-Null
                Write-GeistLog -Message "Created quarantine directory at $quarantineDir"
            } catch {
                Write-GeistLog -Message "Failed to create quarantine directory: $($_.Exception.Message)" -Type "Error"
                return $false
            }
        }

        $fileName = Split-Path $FilePath -Leaf
        $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $quarantinedName = "${timestamp}_$fileName"
        $destination = Join-Path $quarantineDir $quarantinedName

        if ($PSCmdlet.ShouldProcess("Quarantine file", "$FilePath -> $destination")) {
            Move-Item -Path $FilePath -Destination $destination -Force -ErrorAction Stop
            Write-GeistLog -Message "File quarantined: $FilePath -> $destination" -Type "Alert"
            Write-Host "[+] Quarantined file: $fileName" -ForegroundColor Yellow

            $manifestPath = Join-Path $quarantineDir "manifest.log"
            $manifestEntry = "$timestamp|$FilePath|$destination"
            Add-Content -Path $manifestPath -Value $manifestEntry

            return $true
        }

        return $false

    } catch {
        $errorMessage = "Failed to quarantine file: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $false
    }
}
