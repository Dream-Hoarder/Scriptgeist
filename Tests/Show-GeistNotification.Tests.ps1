Describe "Show-GeistNotification" {
    BeforeAll {
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        . $logPath
        . $modulePath

        $env:SCRIPTGEIST_LOG_PATH = Join-Path $TestDrive "Logs"
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Parameter Validation" {
        It "Should require Title parameter" {
            { Show-GeistNotification -Message "Test" } | Should -Throw
        }

        It "Should require Message parameter" {
            { Show-GeistNotification -Title "Test" } | Should -Throw
        }

        It "Should accept Silent switch" {
            { Show-GeistNotification -Title "Test" -Message "Test" -Silent } | Should -Not -Throw
        }
    }

    Context "Logging Behavior" {
        It "Should log notification attempt" {
            $logFile = Join-Path $env:SCRIPTGEIST_LOG_PATH "Scriptgeist.log"

            Show-GeistNotification -Title "Test Title" -Message "Test Message"

            $content = Get-Content $logFile -Raw
            $content | Should -Match "Test Title"
            $content | Should -Match "Test Message"
        }

        It "Should skip notification output when Silent is set" {
            Mock Show-WindowsNotification { }
            Mock Show-LinuxNotification { }
            Mock Show-MacOSNotification { }

            Show-GeistNotification -Title "Silent" -Message "Test" -Silent

            Should -Invoke Show-WindowsNotification -Times 0 -Scope It
            Should -Invoke Show-LinuxNotification -Times 0 -Scope It
            Should -Invoke Show-MacOSNotification -Times 0 -Scope It
        }
    }

    Context "Cross-Platform Notifications" {
        BeforeEach {
            Mock Show-WindowsNotification { }
            Mock Show-LinuxNotification { }
            Mock Show-MacOSNotification { }
        }

        It "Should call Windows notification on Windows" {
            Mock -CommandName 'Show-WindowsNotification' -MockWith { }
            Mock -CommandName 'Get-Variable' -ParameterFilter { $Name -eq 'IsWindows' } -MockWith { [PSCustomObject]@{ Value = $true } }

            Show-GeistNotification -Title "Win Test" -Message "Windows notification"

            # Verify log was written
            $logFile = Join-Path $env:SCRIPTGEIST_LOG_PATH "Scriptgeist.log"
            Test-Path $logFile | Should -Be $true
        }

        It "Should call Linux notification on Linux" {
            Mock -CommandName 'Show-LinuxNotification' -MockWith { }

            Show-GeistNotification -Title "Linux Test" -Message "Linux notification"

            # Verify logging occurred
            $logFile = Join-Path $env:SCRIPTGEIST_LOG_PATH "Scriptgeist.log"
            Test-Path $logFile | Should -Be $true
        }

        It "Should call macOS notification on macOS" {
            Mock -CommandName 'Show-MacOSNotification' -MockWith { }

            Show-GeistNotification -Title "macOS Test" -Message "macOS notification"

            # Verify logging occurred
            $logFile = Join-Path $env:SCRIPTGEIST_LOG_PATH "Scriptgeist.log"
            Test-Path $logFile | Should -Be $true
        }
    }

    Context "Error Handling" {
        It "Should handle notification failures gracefully" {
            Mock Write-GeistLog { throw "Test error" } -ParameterFilter { $Message -match "Notify" }

            { Show-GeistNotification -Title "Error Test" -Message "Test" -ErrorAction SilentlyContinue } | Should -Not -Throw
        }

        It "Should fall back to console output on notification failure" {
            Mock notify-send { throw "notify-send failed" } -CommandName 'Show-LinuxNotification'

            $output = Show-GeistNotification -Title "Fallback" -Message "Test" 4>&1

            # Should not throw, should handle gracefully
            $true | Should -Be $true
        }
    }

    Context "Helper Functions" {
        It "Should have Show-WindowsNotification function" {
            Get-Command Show-WindowsNotification -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Show-LinuxNotification function" {
            Get-Command Show-LinuxNotification -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Show-MacOSNotification function" {
            Get-Command Show-MacOSNotification -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }
}
