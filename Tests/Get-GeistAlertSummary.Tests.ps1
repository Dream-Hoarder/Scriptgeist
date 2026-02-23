Describe "Get-GeistAlertSummary" {
    BeforeAll {
        $logModulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Get-GeistAlertSummary.ps1"
        . $logModulePath
        . $modulePath

        $script:testLogDir = Join-Path $TestDrive "Logs"
        $script:testLogFile = Join-Path $script:testLogDir "Scriptgeist.log"
        New-Item -ItemType Directory -Path $script:testLogDir -Force | Out-Null
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    BeforeEach {
        if (Test-Path $script:testLogFile) {
            Remove-Item $script:testLogFile -Force
        }
    }

    Context "Parameter Validation" {
        It "Should accept MinutesBack parameter" {
            { Get-GeistAlertSummary -MinutesBack 30 } | Should -Not -Throw
        }

        It "Should accept LogPath parameter" {
            $result = Get-GeistAlertSummary -LogPath $script:testLogFile
            $result | Should -Be $null
        }

        It "Should accept IncludeAllTypes switch" {
            { Get-GeistAlertSummary -IncludeAllTypes } | Should -Not -Throw
        }

        It "Should accept RawOutput switch" {
            { Get-GeistAlertSummary -RawOutput } | Should -Not -Throw
        }

        It "Should validate MinutesBack range (1-1440)" {
            { Get-GeistAlertSummary -MinutesBack 0 } | Should -Throw
            { Get-GeistAlertSummary -MinutesBack 1441 } | Should -Throw
        }
    }

    Context "Log Parsing" {
        It "Should return null when log file does not exist" {
            $result = Get-GeistAlertSummary -LogPath "C:\NonExistent\Path.log"
            $result | Should -Be $null
        }

        It "Should parse alert entries from log" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            "[$timestamp] [Alert] Test alert message" | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result | Should -Not -Be $null
            $result.Count | Should -Be 1
            $result.Message | Should -Match "Test alert message"
        }

        It "Should filter by time window" {
            $recentTimestamp = (Get-Date).AddMinutes(-5).ToString("yyyy-MM-dd HH:mm:ss")
            $oldTimestamp = (Get-Date).AddMinutes(-30).ToString("yyyy-MM-dd HH:mm:ss")

            @"
[$oldTimestamp] [Alert] Old alert
[$recentTimestamp] [Alert] Recent alert
"@ | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -MinutesBack 10 -LogPath $script:testLogDir -RawOutput

            $result.Count | Should -Be 1
            $result.Message | Should -Match "Recent alert"
        }

        It "Should include type in output" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            "[$timestamp] [Alert] Type test alert" | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result.Type | Should -Be "Alert"
        }
    }

    Context "IncludeAllTypes Switch" {
        It "Should only return Alert entries by default" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            @"
[$timestamp] [Alert] Alert message
[$timestamp] [Warning] Warning message
[$timestamp] [Error] Error message
"@ | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result.Count | Should -Be 1
            $result.Type | Should -Be "Alert"
        }

        It "Should return Alert, Warning, and Error when IncludeAllTypes is set" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            @"
[$timestamp] [Alert] Alert message
[$timestamp] [Warning] Warning message
[$timestamp] [Error] Error message
"@ | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -IncludeAllTypes -RawOutput

            $result.Count | Should -Be 3
        }
    }

    Context "Error Handling" {
        It "Should handle corrupted log entries gracefully" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            @"
[$timestamp] [Alert] Valid alert
Invalid log line without proper format
[$timestamp] [Alert] Another valid alert
"@ | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result.Count | Should -Be 2
        }

        It "Should return null on error" {
            Mock Get-Content { throw "Read error" }

            $result = Get-GeistAlertSummary -LogPath $script:testLogFile -ErrorAction SilentlyContinue

            $result | Should -Be $null
        }
    }

    Context "Output Formats" {
        It "Should return PSCustomObject array with RawOutput" {
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            "[$timestamp] [Alert] Output test" | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result | Should -BeOfType [PSCustomObject]
        }

        It "Should sort entries by timestamp" {
            $ts1 = (Get-Date).AddMinutes(-5).ToString("yyyy-MM-dd HH:mm:ss")
            $ts2 = (Get-Date).AddMinutes(-2).ToString("yyyy-MM-dd HH:mm:ss")
            $ts3 = (Get-Date).AddMinutes(-3).ToString("yyyy-MM-dd HH:mm:ss")

            @"
[$ts2] [Alert] Second entry
[$ts1] [Alert] First entry
[$ts3] [Alert] Third entry
"@ | Set-Content $script:testLogFile

            $result = Get-GeistAlertSummary -LogPath $script:testLogDir -RawOutput

            $result[0].Message | Should -Match "First entry"
            $result[1].Message | Should -Match "Third entry"
            $result[2].Message | Should -Match "Second entry"
        }
    }
}
