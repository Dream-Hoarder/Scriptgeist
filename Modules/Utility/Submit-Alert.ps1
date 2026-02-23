function Submit-Alert {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [Parameter(Mandatory)]
        [string]$Message,

        [string]$Source = "Scriptgeist",

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [switch]$Attention,

        [switch]$ShouldProcess,

        [string]$Title,

        [string]$Responder
    )

    try {
        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $formattedMessage = "[$timestamp] [$Source] [$Category] $Message"

        Write-GeistLog -Message $formattedMessage -Type "Alert"

        if ($Attention) {
            $notificationTitle = if ($Title) { $Title } else { $Source }
            Show-GeistNotification -Title $notificationTitle -Message $Message
        }

        if ($Category -eq 'Remedial') {
            if ($ShouldProcess -and $PSCmdlet.ShouldProcess($Message, "Execute remedial action")) {
                Write-GeistLog -Message "[Remedial] Action triggered for: $Message" -Type "Warning"
            }
        }

        if ($Responder) {
            Invoke-ResponderFor $Responder
        }

        return [PSCustomObject]@{
            Timestamp = $timestamp
            Source    = $Source
            Category  = $Category
            Message   = $Message
            Success   = $true
        }

    } catch {
        $errorMessage = "Failed to submit alert: $($_.Exception.Message)"
        $stackTrace = $_.ScriptStackTrace
        Write-Warning $errorMessage
        Write-Host "[Alert Fallback] $Message" -ForegroundColor Red

        return [PSCustomObject]@{
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Source    = $Source
            Category  = $Category
            Message   = $Message
            Success   = $false
            Error     = $errorMessage
        }
    }
}
