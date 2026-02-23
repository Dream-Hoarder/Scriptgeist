Describe "Watch-PrivilegedEscalations" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $alertPath = Join-Path $PSScriptRoot "..\Modules\Utility\Submit-Alert.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-PrivilegedEscalations.ps1"

        . $logPath
        . $notifyPath
        . $alertPath
        . $modulePath

        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir

        Mock Invoke-ResponderFor { }
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Parameter Validation" {
        It "Should accept AttentionOnly switch" {
            { Watch-PrivilegedEscalations -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-PrivilegedEscalations -Category $cat } | Should -Not -Throw
            }
        }

        It "Should reject invalid Category values" {
            { Watch-PrivilegedEscalations -Category "Invalid" } | Should -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-WindowsPrivilegeEscalations function" {
            Get-Command Get-WindowsPrivilegeEscalations -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Get-UnixPrivilegeEscalations function" {
            Get-Command Get-UnixPrivilegeEscalations -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Format-PrivilegeEscalationResults function" {
            Get-Command Format-PrivilegeEscalationResults -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Unix Privilege Detection" {
        It "Should detect sudoers entries" {
            Mock Test-Path { return $true } -ParameterFilter { $Path -eq "/etc/sudoers" }
            Mock Get-Content { return @("root ALL=(ALL) ALL", "user ALL=(ALL) NOPASSWD:ALL") }
            Mock Test-Path -ParameterFilter { $PathType -eq "Leaf" } { return $true }

            $result = Get-UnixPrivilegeEscalations -Category "Passive"

            $result | Should -Not -Be $null
            $result.Type | Should -Contain "Sudoers"
        }

        It "Should detect privileged group membership" {
            Mock id { return "uid=1000(user) gid=1000(user) groups=1000(user),27(sudo)" }

            $result = Get-UnixPrivilegeEscalations -Category "Passive"

            $result | Should -Not -Be $null
            $result.Type | Should -Contain "GroupPrivilege"
        }

        It "Should detect SUID binaries" {
            Mock find { return @("/usr/bin/vim", "/usr/bin/find") }

            $result = Get-UnixPrivilegeEscalations -Category "Passive"

            $result | Should -Not -Be $null
        }

        It "Should detect privileged actions in logs" {
            Mock Test-Path { return $true } -ParameterFilter { $Path -match "auth.log" }
            Mock Get-Content { return @("user sudo: user : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/bash") }

            $result = Get-UnixPrivilegeEscalations -Category "Passive"

            $result | Should -Not -Be $null
        }
    }

    Context "Result Formatting" {
        It "Should return null when no alerts" {
            Mock Get-WindowsPrivilegeEscalations { return @() }
            Mock Get-UnixPrivilegeEscalations { return @() }

            $result = Format-PrivilegeEscalationResults -Alerts @() -Category "Passive"

            $result | Should -Be $null
        }

        It "Should return alerts when found" {
            $testAlerts = @(
                [PSCustomObject]@{ Type = "Test"; Source = "Test"; Entry = "Test"; Message = "Test" }
            )

            Mock Submit-Alert { }

            $result = Format-PrivilegeEscalationResults -Alerts $testAlerts -Category "Passive"

            $result.Count | Should -Be 1
        }
    }

    Context "Error Handling" {
        It "Should handle Get-LocalGroupMember errors gracefully" {
            Mock Get-LocalGroupMember { throw "Access denied" }

            { Get-WindowsPrivilegeEscalations -Category "Passive" } | Should -Not -Throw
        }

        It "Should handle whoami errors gracefully" {
            Mock whoami { throw "Command not found" }

            { Get-WindowsPrivilegeEscalations -Category "Passive" } | Should -Not -Throw
        }

        It "Should handle file read errors gracefully" {
            Mock Get-Content { throw "Permission denied" }
            Mock Test-Path { return $true }
            Mock Test-Path -ParameterFilter { $PathType -eq "Leaf" } { return $true }

            { Get-UnixPrivilegeEscalations -Category "Passive" } | Should -Not -Throw
        }

        It "Should handle id command errors gracefully" {
            Mock id { throw "Command not found" }

            { Get-UnixPrivilegeEscalations -Category "Passive" } | Should -Not -Throw
        }
    }

    Context "Logging Behavior" {
        It "Should log scan start" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Watch-PrivilegedEscalations -ErrorAction SilentlyContinue

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Match "Started Watch-PrivilegedEscalations"
            }
        }
    }
}
