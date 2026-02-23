function Watch-CredentialArtifacts {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [switch]$AttentionOnly,
        [switch]$OutputPrompt,
        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [string[]]$CustomPaths,

        [int]$MaxFileSizeMB = 5
    )

    try {
        Write-Host "[*] Scanning for credential artifacts..." -ForegroundColor Cyan
        Write-GeistLog -Message "Started Watch-CredentialArtifacts [$Category]"

        $alerts = [System.Collections.Generic.List[PSCustomObject]]::new()

        $keywords = @(
            "password", "passphrase", "secret", "token", "apikey", "auth",
            "mnemonic", "wallet", "privatekey", "xpub", "xprv",
            "keystore", "seed", "metamask", "ledger", "trustwallet",
            "aws_access_key", "aws_secret", "private_key", "api_secret"
        )

        $extensions = @("*.json", "*.txt", "*.conf", "*.key", "*.pem", "*.ps1", "*.sh", "*.yaml", "*.yml", "*.env")
        $suspiciousFiles = @(
            "vault-data.json", "credentials", "azureProfile.json", "gcloud.json",
            "Login Data", "Cookies", "Web Data", ".env", "id_rsa", "id_ed25519",
            ".netrc", "_netrc", ".pgpass", "credentials.db"
        )

        $scanPaths = if ($CustomPaths) {
            $CustomPaths
        } else {
            Get-CredentialScanPaths
        }

        $maxFileSize = $MaxFileSizeMB * 1MB

        foreach ($path in $scanPaths) {
            if (-not (Test-Path -LiteralPath $path)) { continue }

            try {
                $files = Get-ChildItem -Path $path -Recurse -Include $extensions -File -ErrorAction SilentlyContinue
                $extraFiles = Get-ChildItem -Path $path -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
                    $suspiciousFiles -contains $_.Name
                }
                $allFiles = @($files) + @($extraFiles) | Where-Object { $_.Length -lt $maxFileSize } | Sort-Object -Unique -Property FullName

                foreach ($file in $allFiles) {
                    $fileAlerts = Scan-FileForCredentials -File $file -Keywords $keywords -Category $Category -AttentionOnly:$AttentionOnly

                    if ($fileAlerts) {
                        foreach ($alert in $fileAlerts) {
                            $alerts.Add($alert)

                            if ($Category -eq 'Remedial' -and $PSCmdlet.ShouldProcess($alert.File, "Remediate credential artifact")) {
                                Write-GeistLog -Message "[Remedial] Would act on: $($alert.File)" -Type "Warning"
                            }

                            Invoke-ResponderFor 'Watch-CredentialArtifacts'
                        }
                    }
                }
            } catch {
                $errorMsg = "Error scanning '$path': $($_.Exception.Message)"
                Write-GeistLog -Message "[Warning][$Category] $errorMsg" -Type "Warning"
            }
        }

        $result = Format-CredentialScanResult -Alerts $alerts -Category $Category

        if ($OutputPrompt -and $alerts.Count -gt 0) {
            Export-CredentialAlerts -Alerts $alerts
        }

        return $result

    } catch {
        $errorMessage = "Critical error in Watch-CredentialArtifacts: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $null
    }
}

function Get-CredentialScanPaths {
    $paths = @()

    if ($IsWindows) {
        $paths = @(
            "$env:USERPROFILE\Downloads",
            "$env:USERPROFILE\Documents",
            "$env:APPDATA",
            "$env:LOCALAPPDATA",
            "$env:TEMP"
        )

        $browserPaths = @(
            "$env:APPDATA\Google\Chrome\User Data\Default",
            "$env:APPDATA\Mozilla\Firefox\Profiles",
            "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"
        )
        $paths += $browserPaths
    } elseif ($IsLinux -or $IsMacOS) {
        $homePath = $env:HOME
        if (-not $homePath) {
            $homePath = [System.Environment]::GetEnvironmentVariable("HOME")
        }

        $paths = @(
            "$homePath/Downloads",
            "$homePath/.config",
            "$homePath/.local",
            "$homePath/.ssh",
            "$homePath",
            "/tmp"
        )

        $browserPaths = @(
            "$homePath/.mozilla/firefox",
            "$homePath/.config/google-chrome/Default",
            "$homePath/.config/chromium/Default"
        )
        $paths += $browserPaths
    }

    return $paths | Where-Object { $_ }
}

function Scan-FileForCredentials {
    param (
        [System.IO.FileInfo]$File,
        [string[]]$Keywords,
        [string]$Category,
        [switch]$AttentionOnly
    )

    $alerts = @()

    try {
        $lines = Get-Content -Path $File.FullName -ErrorAction SilentlyContinue

        foreach ($line in $lines) {
            foreach ($keyword in $Keywords) {
                $pattern = "$keyword\s*[:=]\s*['`"]?[A-Za-z0-9\-_]{6,}"
                if ($line -match $pattern) {
                    $redacted = $line -replace "(['`""]?)[A-Za-z0-9\-_]{4,}(['`""]?)", '***'
                    $msg = "[Credential][$Category] $($File.FullName): $redacted"

                    $alerts += [PSCustomObject]@{
                        File      = $File.FullName
                        Keyword   = $keyword
                        Line      = $redacted
                        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                    }

                    Write-GeistLog -Message $msg -Type "Alert"

                    if ($AttentionOnly) {
                        Show-GeistNotification -Title "Credential Artifact" -Message $msg
                    }

                    break
                }
            }
        }
    } catch {
        Write-GeistLog -Message "[Warning][$Category] Error reading $($File.FullName): $($_.Exception.Message)" -Type "Warning"
    }

    return $alerts
}

function Format-CredentialScanResult {
    param (
        $Alerts,
        [string]$Category
    )

    if ($Alerts.Count -eq 0) {
        Write-Host "[+] No credential artifacts found." -ForegroundColor Green
        Write-GeistLog -Message "No findings in Watch-CredentialArtifacts [$Category]"
        return $null
    }

    Write-GeistLog -Message "Completed Watch-CredentialArtifacts [$Category] with $($Alerts.Count) findings"
    Write-Host "[!] Credential scan complete. Findings: $($Alerts.Count)" -ForegroundColor Yellow

    if ($Host.UI.RawUI.WindowTitle -and (Get-Command Out-GridView -ErrorAction SilentlyContinue)) {
        $Alerts | Out-GridView -Title "Credential Artifacts Found"
    }

    return $Alerts
}

function Export-CredentialAlerts {
    param (
        $Alerts
    )

    Write-Host ""
    Write-Host "[?] Export format options:" -ForegroundColor Cyan
    Write-Host "1) Text (.txt)"
    Write-Host "2) CSV (.csv)"
    Write-Host "3) JSON (.json)"
    Write-Host "4) Open in VS Code"
    Write-Host "5) Skip export"
    $choice = Read-Host "Enter your choice (1-5)"

    if ($choice -eq '5') { return }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $basePath = if ($IsWindows) {
        Join-Path $env:TEMP "CredentialArtifacts_$timestamp"
    } else {
        Join-Path $env:HOME "CredentialArtifacts_$timestamp"
    }

    switch ($choice) {
        '1' {
            $file = "$basePath.txt"
            $Alerts | ForEach-Object { "$($_.File) => $($_.Keyword): $($_.Line)" } | Set-Content $file
            Write-Host "Saved to $file" -ForegroundColor Green
        }
        '2' {
            $file = "$basePath.csv"
            $Alerts | Export-Csv -Path $file -NoTypeInformation
            Write-Host "Saved to $file" -ForegroundColor Green
        }
        '3' {
            $file = "$basePath.json"
            $Alerts | ConvertTo-Json -Depth 5 | Set-Content $file
            Write-Host "Saved to $file" -ForegroundColor Green
        }
        '4' {
            $file = "$basePath.json"
            $Alerts | ConvertTo-Json -Depth 5 | Set-Content $file
            if (Get-Command code -ErrorAction SilentlyContinue) {
                & code $file
                Write-Host "Opened in VS Code: $file" -ForegroundColor Green
            } else {
                Write-Warning "VS Code is not installed or not available in PATH."
            }
        }
        Default {
            Write-Warning "Invalid choice. No export created."
        }
    }
}
