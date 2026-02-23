function Invoke-Isolation {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [ValidateSet('Full', 'Outbound', 'Critical')]
        [string]$Mode = 'Outbound',

        [string]$AllowedSubnet,

        [switch]$Force
    )

    try {
        Write-GeistLog -Message "Network isolation requested (Mode: $Mode)" -Type "Alert"

        if (-not $PSCmdlet.ShouldProcess("Host", "Isolate from network ($Mode)")) {
            return $false
        }

        if ($IsWindows) {
            return Invoke-WindowsIsolation -Mode $Mode -AllowedSubnet $AllowedSubnet
        } elseif ($IsLinux) {
            return Invoke-LinuxIsolation -Mode $Mode
        } elseif ($IsMacOS) {
            return Invoke-MacOSIsolation -Mode $Mode
        } else {
            Write-GeistLog -Message "Unsupported OS for network isolation" -Type "Warning"
            return $false
        }

    } catch {
        $errorMessage = "Network isolation failed: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $false
    }
}

function Invoke-WindowsIsolation {
    param (
        [string]$Mode,
        [string]$AllowedSubnet
    )

    try {
        $ruleName = "Scriptgeist Host Isolation"

        $existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if ($existingRule) {
            Write-GeistLog -Message "Isolation rule already exists, removing old rule" -Type "Warning"
            Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        }

        $remoteAddresses = if ($AllowedSubnet) {
            @("0.0.0.0/0", "::/0") | Where-Object { $_ -ne $AllowedSubnet }
        } else {
            @("0.0.0.0/0", "::/0")
        }

        if ($Mode -in @('Full', 'Outbound')) {
            New-NetFirewallRule -DisplayName $ruleName `
                -Direction Outbound `
                -Action Block `
                -RemoteAddress $remoteAddresses `
                -Protocol Any `
                -Profile Any `
                -ErrorAction Stop | Out-Null
        }

        if ($Mode -eq 'Full') {
            New-NetFirewallRule -DisplayName "$ruleName (Inbound)" `
                -Direction Inbound `
                -Action Block `
                -RemoteAddress $remoteAddresses `
                -Protocol Any `
                -Profile Any `
                -ErrorAction Stop | Out-Null
        }

        Write-GeistLog -Message "Host isolated via Windows Firewall (Mode: $Mode)" -Type "Alert"
        Write-Host "[!] Network isolation activated (Mode: $Mode)" -ForegroundColor Red
        return $true

    } catch {
        Write-GeistLog -Message "Windows isolation failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}

function Invoke-LinuxIsolation {
    param ([string]$Mode)

    try {
        if ($Mode -eq 'Full') {
            Invoke-Expression "sudo iptables -P INPUT DROP"
            Invoke-Expression "sudo iptables -P OUTPUT DROP"
        } else {
            Invoke-Expression "sudo iptables -P OUTPUT DROP"
        }

        Write-GeistLog -Message "Host isolated via iptables (Mode: $Mode)" -Type "Alert"
        Write-Host "[!] Network isolation activated (Mode: $Mode)" -ForegroundColor Red
        return $true

    } catch {
        Write-GeistLog -Message "iptables isolation failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}

function Invoke-MacOSIsolation {
    param ([string]$Mode)

    try {
        $pfRules = if ($Mode -eq 'Full') {
            "block drop in all`nblock drop out all"
        } else {
            "block drop out all"
        }

        $tempRuleFile = "/tmp/scriptgeist_pf_rules.conf"
        Set-Content -Path $tempRuleFile -Value $pfRules -Force

        Invoke-Expression "sudo pfctl -f $tempRuleFile"
        Invoke-Expression "sudo pfctl -e"

        Write-GeistLog -Message "Host isolated via pfctl (Mode: $Mode)" -Type "Alert"
        Write-Host "[!] Network isolation activated (Mode: $Mode)" -ForegroundColor Red
        return $true

    } catch {
        Write-GeistLog -Message "pfctl isolation failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}

function Undo-Isolation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param ()

    try {
        Write-GeistLog -Message "Network isolation removal requested" -Type "Alert"

        if ($IsWindows) {
            Get-NetFirewallRule -DisplayName "Scriptgeist Host Isolation*" -ErrorAction SilentlyContinue |
                Remove-NetFirewallRule -ErrorAction SilentlyContinue
        } elseif ($IsLinux) {
            Invoke-Expression "sudo iptables -P INPUT ACCEPT"
            Invoke-Expression "sudo iptables -P OUTPUT ACCEPT"
        } elseif ($IsMacOS) {
            Invoke-Expression "sudo pfctl -d"
        }

        Write-GeistLog -Message "Network isolation removed" -Type "Info"
        Write-Host "[+] Network isolation removed" -ForegroundColor Green
        return $true

    } catch {
        Write-GeistLog -Message "Failed to remove isolation: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}
