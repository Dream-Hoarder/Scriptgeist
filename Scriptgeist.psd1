@{
    RootModule        = 'Scriptgeist.psm1'
    ModuleVersion     = '2.0.0'
    GUID              = '953244c8-968e-44ac-a158-d95677d2b8eb'
    Author            = 'Willie Bonner Jr'
    CompanyName       = 'Scriptgeist Security'
    Description       = 'An intelligent PowerShell sentinel for system monitoring, anomaly detection, and proactive defense.'
    PowerShellVersion = '7.0'
    Copyright         = '(c) 2025 Willie Bonner Jr. All rights reserved.'

    FunctionsToExport = @(
        'Start-Scriptgeist',

        'Watch-ProcessAnomalies',
        'Watch-NetworkAnomalies',
        'Watch-LogTampering',
        'Watch-CredentialArtifacts',
        'Watch-GuestSessions',
        'Watch-SystemIntegrity',
        'Watch-PersistenceMechanisms',
        'Watch-FileSurveillance',
        'Watch-PrivilegedEscalations',
        'Watch-UserAccountChanges',
        'Watch-ExternalMounts',
        'Watch-RemoteAccessChanges',
        'Watch-SystemLogs',
        'Watch-LogReplicator',

        'Get-SystemLogs',
        'Get-GeistAlertSummary',

        'Stop-MaliciousProcess',
        'Stop-ProcessAnomalies',
        'Stop-GuestSessions',
        'Stop-ExternalMounts',
        'Stop-LogReplicator',
        'Stop-UserAccountChanges',
        'Stop-SystemIntegrity',
        'Stop-NetworkAnomalies',

        'Set-Quarantine',
        'Block-ThreatIP',
        'Invoke-Isolation',
        'Undo-Isolation',
        'Start-AutoRemediate',
        'Invoke-ScriptgeistResponder',

        'Write-GeistLog',
        'Show-GeistNotification',
        'Submit-Alert',
        'Export-GeistReport',
        'Invoke-ReportScheduler',
        'Stop-ReportScheduler'
    )

    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags         = @('security', 'defense', 'monitoring', 'cybersecurity', 'powershell', 'forensics', 'incident-response')
            ProjectUri   = 'https://github.com/williebonnerjr/Scriptgeist'
            LicenseUri   = 'https://opensource.org/licenses/MIT'
            ReleaseNotes = 'v2.0.0 - Production release with full module coverage, Linux support, and comprehensive testing.'
        }
    }

    CompatiblePSEditions = @('Core', 'Desktop')
    NestedModules        = @()
    RequiredAssemblies   = @()
    RequiredModules      = @()
    FileList             = @()
    HelpInfoURI          = 'https://github.com/williebonnerjr/Scriptgeist/wiki'
    DefaultCommandPrefix = ''
}
