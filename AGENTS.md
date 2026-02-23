# AGENTS.md - Scriptgeist Development Guide

## Project Overview

Scriptgeist is a PowerShell-based security sentinel for real-time system monitoring, anomaly detection, and proactive defense. It supports Windows, Linux, and macOS.

---

## Prerequisites

- **PowerShell 7.0+** (required)
- **Required Modules** (install via `Install-Module -Name <Module> -Scope CurrentUser`):
  - `BurntToast` - Windows desktop notifications
  - `PSScriptAnalyzer` - Code linting
  - `Pester` v5+ - Unit testing framework

---

## Build/Lint/Test Commands

### Linting
```powershell
# Install PSScriptAnalyzer if not present
Install-Module -Name PSScriptAnalyzer -Force -Scope CurrentUser

# Lint all PowerShell files
Invoke-ScriptAnalyzer -Path . -Recurse

# Lint a single file
Invoke-ScriptAnalyzer -Path ./Modules/Watch/Watch-CredentialArtifacts.ps1

# Lint with specific severity
Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error, Warning
```

### Testing

#### Manual Testing
```powershell
# Via CLI (recommended - handles logging automatically)
./Scriptgeist-CLI.ps1 -Module Watch-CredentialArtifacts

# With arguments
./Scriptgeist-CLI.ps1 -Module Watch-NetworkAnomalies -ModuleArgs '-AttentionOnly'

# Run all modules
./Scriptgeist-CLI.ps1 -Module All

# Direct execution (logging must be handled manually)
. ./Modules/Watch/Watch-CredentialArtifacts.ps1
Watch-CredentialArtifacts -AttentionOnly
```

#### Automated Testing (Pester v5+)
```powershell
# Install Pester if not present
Install-Module -Name Pester -Force -Scope CurrentUser

# Run all tests
Invoke-Pester -Path ./Tests

# Run a single test file
Invoke-Pester -Path ./Tests/Watch-CredentialArtifacts.Tests.ps1

# Run with code coverage
Invoke-Pester -Path ./Tests -CodeCoverage ./Modules/Utility/*.ps1

# Run specific describe block
Invoke-Pester -Path ./Tests/Watch-CredentialArtifacts.Tests.ps1 -Describe "Credential Scanning"
```

**Testing Guidelines:**
- Tests must reside in the `Tests/` folder with naming convention `*.Tests.ps1`
- Use Pester v5+ syntax (BeforeEach/AfterEach, Context, Describe)
- Goal: Achieve 70% code coverage for `Modules/Utility/` folder first
- Mock external dependencies (network calls, file system, registry)

### Release
```powershell
# Interactive release (suggests version bump based on commits)
./release.ps1

# Specify bump type
./release.ps1 -BumpType minor
```

---

## Security & Privacy (The "Vibe" Rules)

- **Zero Telemetry:** Never write code that pings an external server unless explicitly requested
- **Silent Mode:** On Linux/Ubuntu, favor `systemd` services that run quietly in the background
- **Hardened Logging:** Ensure `Write-GeistLog` never prints plain-text passwords, even if passed in an error object
- **No Secrets in Code:** Never commit API keys, credentials, or sensitive configuration

---

## Commit Conventions

The release script (`release.ps1`) parses commit messages to suggest version bumps. Use these prefixes:

| Prefix | Version Bump | Example |
|--------|--------------|---------|
| `feat:`, `add:`, `new` | Minor | `feat: add Watch-USBDevices module` |
| `fix:`, `patch:`, `docs:` | Patch | `fix: correct path resolution in Linux` |
| `BREAKING CHANGE:`, `core rewrite` | Major | `BREAKING CHANGE: restructure module loader` |

**Good commit messages:**
```
feat: add persistence mechanism detection for systemd
fix: resolve cross-platform path issues in Watch-CredentialArtifacts
docs: update README with new module list
```

---

## Project Structure

```
Scriptgeist/
├── Scriptgeist-CLI.ps1     # Main CLI entry point
├── Scriptgeist.psm1        # Core module loader
├── Scriptgeist.psd1        # Module manifest
├── release.ps1             # Release automation
├── Modules/
│   ├── Watch/              # Anomaly detection watchers
│   ├── Monitor/            # Real-time surveillance modules
│   ├── Responder/          # Countermeasures and remediation
│   ├── Utility/            # Shared utilities (logging, notifications)
│   └── Reporting/          # Report generation and scheduling
├── GUI/                    # Cross-platform GUI (WinForms/Terminal)
├── Tests/                  # Pester test files (*.Tests.ps1)
├── Logs/                   # Runtime log storage
└── Assets/                 # Images, icons, sounds
```

---

## Code Style Guidelines

### Naming Conventions

- **Functions**: Use `Verb-Noun` pattern with approved PowerShell verbs
  ```powershell
  # Good
  function Watch-CredentialArtifacts { }
  function Invoke-GeistResponder { }
  function Export-GeistReport { }

  # Bad
  function watch_creds { }
  function doResponder { }
  ```

- **Prefix**: Use `Geist` or `Scriptgeist` prefix for custom functions
  ```powershell
  Write-GeistLog
  Show-GeistNotification
  Start-Scriptgeist
  ```

- **Variables**: Use camelCase for local variables, PascalCase for hashtables/objects
  ```powershell
  $scanPaths = @(...)
  $alerts = @()
  $metadata = @{ Hostname = $env:COMPUTERNAME }
  ```

- **Parameters**: Use PascalCase
  ```powershell
  param (
      [string]$OutputPath,
      [switch]$AttentionOnly
  )
  ```

- **File Naming**: Use hyphens, not underscores
  ```powershell
  # Good
  Watch-CredentialArtifacts.ps1
  Watch-UserAccountChanges.ps1

  # Bad (existing file - needs refactor)
  Watch_UserAccountChanges.ps1
  ```

### Function Structure

Always use `[CmdletBinding()]` and include `SupportsShouldProcess` for actions that modify state:

```powershell
function Invoke-SomeAction {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [Parameter(Mandatory)]
        [string]$Target,

        [ValidateSet('Passive', 'Interactive', 'Remedial')]
        [string]$Category = 'Passive',

        [switch]$Force
    )

    if ($PSCmdlet.ShouldProcess($Target, "Action description")) {
        # Perform action
    }
}
```

### Parameter Validation

Use PowerShell validation attributes:

```powershell
param (
    [Parameter(Mandatory)]
    [string]$Name,

    [ValidateSet('Option1', 'Option2', 'Option3')]
    [string]$Choice = 'Option1',

    [ValidatePattern('^(?:\d{1,3}\.){3}\d{1,3}$')]
    [string]$IPAddress,

    [ValidateRange(1, 100)]
    [int]$Threshold = 10
)
```

### Cross-Platform Compatibility

Always detect and handle platform differences:

```powershell
if ($IsWindows) {
    # Windows-specific code
} elseif ($IsLinux) {
    # Linux-specific code
} elseif ($IsMacOS) {
    # macOS-specific code
} else {
    Write-Warning "Unsupported platform"
    return
}
```

---

## Error Handling

### Logging Pattern

Use `Write-GeistLog` for all significant events:

```powershell
Write-GeistLog -Message "Started Watch-CredentialArtifacts [$Category]"
Write-GeistLog -Message "Error reading file: $_" -Type "Error"
Write-GeistLog -Message "Suspicious activity detected" -Type "Alert"
```

Valid types: `Info`, `Warning`, `Error`, `Alert`, `Log`, `Notify`

### Try-Catch Pattern

```powershell
try {
    $result = Get-Content -Path $file -ErrorAction Stop
} catch {
    Write-GeistLog -Message "Failed to read '$file': $_" -Type "Warning"
    Write-Warning "Error: $_"
}
```

### Console Output

Use colored output for user feedback:

```powershell
Write-Host "[*] Starting scan..." -ForegroundColor Cyan
Write-Host "[+] Found $($alerts.Count) issues" -ForegroundColor Yellow
Write-Host "[✓] No issues found" -ForegroundColor Green
Write-Warning "Potential issue detected"
```

---

## Debugging

```powershell
# Load module interactively
. ./Scriptgeist.psm1

# Set breakpoint on a function
Set-PSBreakpoint -Command Watch-CredentialArtifacts

# Set breakpoint on line
Set-PSBreakpoint -Script ./Modules/Watch/Watch-CredentialArtifacts.ps1 -Line 50

# Run with verbose output
Watch-CredentialArtifacts -Verbose

# Check loaded functions
Get-Command -Module Scriptgeist
```

---

## Module Development

### Adding a New Watcher Module

1. Create file in `Modules/Watch/` with name `Watch-<FeatureName>.ps1`
2. Use the standard function template with `[CmdletBinding()]`
3. Include `Category` parameter with `ValidateSet('Passive', 'Interactive', 'Remedial')`
4. Support `-AttentionOnly` switch for alert-only mode
5. Always call `Write-GeistLog` for start/stop/important events
6. Call `Invoke-ResponderFor 'Watch-<FeatureName>'` for remediation hooks
7. Register in `Scriptgeist.psd1` FunctionsToExport array
8. Add mapping in `Invoke-ResponderFor` switch statement (Scriptgeist.psm1)

### Adding a New Responder

1. Create file in `Modules/Responder/` with name `<Action>-<Target>.ps1`
2. Use `[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]`
3. Log all actions via `Write-GeistLog`
4. Handle cross-platform differences
5. Add mapping in `Invoke-ResponderFor` switch statement (Scriptgeist.psm1)
6. Register in `Scriptgeist.psd1` FunctionsToExport

### Writing Tests

```powershell
Describe "Watch-CredentialArtifacts" {
    BeforeAll {
        . ./Modules/Utility/Write-GeistLog.ps1
        . ./Modules/Watch/Watch-CredentialArtifacts.ps1
    }

    Context "Credential Scanning" {
        It "Should detect password in JSON file" {
            # Create test file
            $testFile = Join-Path $TestDrive "test.json"
            '{"password": "secret123"}' | Set-Content $testFile

            # Mock logging
            Mock Write-GeistLog { }

            # Run test
            Watch-CredentialArtifacts -AttentionOnly

            # Assert
            Should -Invoke Write-GeistLog -ParameterFilter {
                $Message -match "password"
            }
        }
    }
}
```

---

## Import and Execution

- Modules are dot-sourced via `Import-ScriptgeistModules` in Scriptgeist.psm1
- CLI handles logging path automatically - do not pass `-LogPath` to modules directly
- Use `./Scriptgeist-CLI.ps1 -List` to discover available modules

---

## Key Utilities

| Function | Purpose |
|----------|---------|
| `Write-GeistLog` | Unified logging to Scriptgeist.log |
| `Show-GeistNotification` | Cross-platform desktop notifications |
| `Invoke-ResponderFor` | Router for watcher-to-responder mapping |
| `Export-GeistReport` | Generate reports in Text/JSON/HTML |
| `Import-ScriptgeistModules` | Load all modules from Modules/ folder |
| `Start-Scriptgeist` | Launch all watchers as background jobs |

---

## Important Notes

- Never commit secrets, API keys, or credential files
- All modules should support `-AttentionOnly` switch for alert-only mode
- Logs are stored in `Logs/` directory
- Module version is in `Scriptgeist.psd1`
- Requires PowerShell 7.0+
- When in doubt, check existing modules for patterns
