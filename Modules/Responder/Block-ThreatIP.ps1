function Block-ThreatIP {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('^(?:\d{1,3}\.){3}\d{1,3}$')]
        [string]$IPAddress,

        [ValidateSet('Inbound', 'Outbound', 'Both')]
        [string]$Direction = 'Outbound',

        [string]$RuleName,

        [switch]$Force
    )

    try {
        $ruleName = if ($RuleName) { $RuleName } else { "Scriptgeist Block $IPAddress" }
        Write-GeistLog -Message "Requested block for IP: $IPAddress (Direction: $Direction)" -Type "Alert"

        if (-not $PSCmdlet.ShouldProcess($IPAddress, "Block IP address")) {
            return $false
        }

        if ($IsWindows) {
            return Invoke-WindowsIPBlock -IPAddress $IPAddress -Direction $Direction -RuleName $ruleName
        } elseif ($IsLinux) {
            return Invoke-LinuxIPBlock -IPAddress $IPAddress -Direction $Direction
        } elseif ($IsMacOS) {
            return Invoke-MacOSIPBlock -IPAddress $IPAddress
        } else {
            Write-GeistLog -Message "Unsupported OS for IP blocking" -Type "Warning"
            return $false
        }

    } catch {
        $errorMessage = "Failed to block IP '$IPAddress': $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-GeistLog -Message "$errorMessage`nStack: $stackTrace" -Type "Error"
        Write-Warning $errorMessage
        return $false
    }
}

function Invoke-WindowsIPBlock {
    param (
        [string]$IPAddress,
        [string]$Direction,
        [string]$RuleName
    )

    try {
        $directions = if ($Direction -eq 'Both') { @('Inbound', 'Outbound') } else { @($Direction) }

        foreach ($dir in $directions) {
            $existingRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
            if ($existingRule) {
                Write-GeistLog -Message "Firewall rule already exists: $RuleName" -Type "Warning"
                return $true
            }

            New-NetFirewallRule -DisplayName $RuleName `
                -Direction $dir `
                -RemoteAddress $IPAddress `
                -Action Block `
                -Protocol Any `
                -Profile Any `
                -ErrorAction Stop | Out-Null
        }

        Write-GeistLog -Message "Windows firewall rule added to block IP: $IPAddress ($Direction)" -Type "Info"
        Write-Host "[+] Blocked IP: $IPAddress" -ForegroundColor Yellow
        return $true

    } catch {
        Write-GeistLog -Message "Windows firewall block failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}

function Invoke-LinuxIPBlock {
    param (
        [string]$IPAddress,
        [string]$Direction
    )

    try {
        $directions = if ($Direction -eq 'Both') { @('INPUT', 'OUTPUT') } else { @('OUTPUT') }

        foreach ($dir in $directions) {
            $cmd = "sudo iptables -A $dir -d $IPAddress -j DROP"
            Invoke-Expression $cmd
        }

        Write-GeistLog -Message "IP blocking rule added via iptables: $IPAddress" -Type "Info"
        Write-Host "[+] Blocked IP: $IPAddress" -ForegroundColor Yellow
        return $true

    } catch {
        Write-GeistLog -Message "iptables block failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}

function Invoke-MacOSIPBlock {
    param ([string]$IPAddress)

    try {
        $blockCmd = "sudo pfctl -t blocked -T add $IPAddress"
        Invoke-Expression $blockCmd

        Write-GeistLog -Message "IP blocking rule added via pfctl: $IPAddress" -Type "Info"
        Write-Host "[+] Blocked IP: $IPAddress" -ForegroundColor Yellow
        return $true

    } catch {
        Write-GeistLog -Message "pfctl block failed: $($_.Exception.Message)" -Type "Error"
        return $false
    }
}
