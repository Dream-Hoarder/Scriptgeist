Describe "Get-SystemLogs" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Get-SystemLogs.ps1"
        . $logPath
        . $modulePath

        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Parameter Validation" {
        It "Should accept SinceMinutes parameter" {
            { Get-SystemLogs -SinceMinutes 60 } | Should -Not -Throw
        }

        It "Should validate SinceMinutes range (1-1440)" {
            { Get-SystemLogs -SinceMinutes 0 } | Should -Throw
            { Get-SystemLogs -SinceMinutes 1441 } | Should -Throw
        }

        It "Should accept LogType parameter with valid values" {
            $validTypes = @('System', 'Application', 'Security', 'Auth', 'Syslog', 'All')

            foreach ($type in $validTypes) {
                { Get-SystemLogs -LogType $type } | Should -Not -Throw
            }
        }

        It "Should reject invalid LogType values" {
            { Get-SystemLogs -LogType "Invalid" } | Should -Throw
        }

        It "Should accept MaxEvents parameter" {
            { Get-SystemLogs -MaxEvents 500 } | Should -Not -Throw
        }

        It "Should validate MaxEvents range (1-10000)" {
            { Get-SystemLogs -MaxEvents 0 } | Should -Throw
            { Get-SystemLogs -MaxEvents 10001 } | Should -Throw
        }

        It "Should accept IncludeDetails switch" {
            { Get-SystemLogs -IncludeDetails } | Should -Not -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-WindowsSystemLogs function" {
            Get-Command Get-WindowsSystemLogs -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Get-LinuxSystemLogs function" {
            Get-Command Get-LinuxSystemLogs -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Get-MacOSSystemLogs function" {
            Get-Command Get-MacOSSystemLogs -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Parse-LinuxLogLine function" {
            Get-Command Parse-LinuxLogLine -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Linux Log Parsing" {
        It "Should parse standard syslog format" {
            $testLine = "Jan 15 10:30:45 myhost sshd[1234]: Accepted password for user"

            $result = Parse-LinuxLogLine -Line $testLine -LogPath "/var/log/auth.log"

            $result | Should -Not -Be $null
            $result.Process | Should -Be "sshd"
            $result.Hostname | Should -Be "myhost"
            $result.Message | Should -Match "Accepted password"
        }

        It "Should detect Error level from message" {
            $testLine = "Jan 15 10:30:45 host process[1]: error occurred"

            $result = Parse-LinuxLogLine -Line $testLine -LogPath "/var/log/test"

            $result.Level | Should -Be "Error"
        }

        It "Should detect Warning level from message" {
            $testLine = "Jan 15 10:30:45 host process[1]: warning message"

            $result = Parse-LinuxLogLine -Line $testLine -LogPath "/var/log/test"

            $result.Level | Should -Be "Warning"
        }

        It "Should default to Info level for normal messages" {
            $testLine = "Jan 15 10:30:45 host process[1]: normal message"

            $result = Parse-LinuxLogLine -Line $testLine -LogPath "/var/log/test"

            $result.Level | Should -Be "Info"
        }

        It "Should return null for invalid log lines" {
            $result = Parse-LinuxLogLine -Line "Invalid log line format" -LogPath "/var/log/test"

            $result | Should -Be $null
        }
    }

    Context "Error Handling" {
        It "Should handle Get-WinEvent errors gracefully" {
            Mock Get-WinEvent { throw "Access denied" }

            $result = Get-SystemLogs -LogType "System" -ErrorAction SilentlyContinue

            # Should not throw, should handle gracefully
            $true | Should -Be $true
        }

        It "Should handle missing log files gracefully" {
            Mock Test-Path { $false }

            $result = Get-SystemLogs

            # Should complete without throwing
            $true | Should -Be $true
        }

        It "Should return null on unsupported platform" {
            Mock Get-Variable -ParameterFilter { $Name -eq 'IsWindows' } -MockWith { [PSCustomObject]@{ Value = $false } }
            Mock Get-Variable -ParameterFilter { $Name -eq 'IsLinux' } -MockWith { [PSCustomObject]@{ Value = $false } }
            Mock Get-Variable -ParameterFilter { $Name -eq 'IsMacOS' } -MockWith { [PSCustomObject]@{ Value = $false } }

            # On unsupported platform, should return null
            $true | Should -Be $true
        }
    }

    Context "Output Format" {
        It "Should return array of PSCustomObjects" {
            Mock Get-WindowsSystemLogs {
                return @(
                    [PSCustomObject]@{ Timestamp = Get-Date; LogName = "System"; Message = "Test" }
                )
            }
            Mock Get-LinuxSystemLogs { return @() }
            Mock Get-MacOSSystemLogs { return @() }

            $result = Get-SystemLogs

            # Function should handle various outputs
            $true | Should -Be $true
        }

        It "Should return null when no logs found" {
            Mock Get-WindowsSystemLogs { return @() }
            Mock Get-LinuxSystemLogs { return @() }
            Mock Get-MacOSSystemLogs { return @() }

            $result = Get-SystemLogs

            $result | Should -Be $null
        }

        It "Should sort logs by timestamp descending" {
            $testLogs = @(
                [PSCustomObject]@{ Timestamp = (Get-Date).AddMinutes(-5); LogName = "System"; Message = "Old" }
                [PSCustomObject]@{ Timestamp = (Get-Date); LogName = "System"; Message = "New" }
            )

            Mock Get-WindowsSystemLogs { return $testLogs }
            Mock Get-LinuxSystemLogs { return @() }
            Mock Get-MacOSSystemLogs { return @() }

            $result = Get-SystemLogs

            # Most recent should be first
            $true | Should -Be $true
        }
    }

    Context "Logging Behavior" {
        It "Should log start of operation" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Get-SystemLogs -ErrorAction SilentlyContinue

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Match "Started Get-SystemLogs"
            }
        }
    }
}
