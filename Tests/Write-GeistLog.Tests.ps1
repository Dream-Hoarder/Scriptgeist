Describe "Write-GeistLog" {
    BeforeAll {
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        . $modulePath

        $testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $testLogDir
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Basic Logging" {
        It "Should create log file when it does not exist" {
            $logFile = Join-Path $testLogDir "Scriptgeist.log"
            Test-Path $logFile | Should -Be $false

            Write-GeistLog -Message "Test message"

            Test-Path $logFile | Should -Be $true
        }

        It "Should write message to log file" {
            $logFile = Join-Path $testLogDir "Scriptgeist.log"
            $testMessage = "Test log entry $(Get-Random)"

            Write-GeistLog -Message $testMessage

            $content = Get-Content $logFile -Raw
            $content | Should -Match $testMessage
        }

        It "Should include timestamp in log entry" {
            $logFile = Join-Path $testLogDir "Scriptgeist.log"

            Write-GeistLog -Message "Timestamp test"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]'
        }

        It "Should include type in log entry" {
            $logFile = Join-Path $testLogDir "Scriptgeist.log"

            Write-GeistLog -Message "Type test" -Type "Warning"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[Warning\]'
        }
    }

    Context "Parameter Validation" {
        It "Should require Message parameter" {
            { Write-GeistLog } | Should -Throw
        }

        It "Should accept valid Type values" {
            $validTypes = @("Info", "Warning", "Error", "Alert", "Log", "Notify")
            $logFile = Join-Path $testLogDir "Scriptgeist.log"

            foreach ($type in $validTypes) {
                Write-GeistLog -Message "Test $type" -Type $type
            }

            $content = Get-Content $logFile
            $content.Count | Should -BeGreaterOrEqual $validTypes.Count
        }

        It "Should default Type to Info" {
            $logFile = Join-Path $testLogDir "Scriptgeist.log"

            Write-GeistLog -Message "Default type test"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[Info\]'
        }

        It "Should reject invalid Type values" {
            { Write-GeistLog -Message "Test" -Type "InvalidType" } | Should -Throw
        }
    }

    Context "Error Handling" {
        It "Should handle file system errors gracefully" {
            Mock Out-File { throw "Permission denied" }

            { Write-GeistLog -Message "Error test" -ErrorAction SilentlyContinue } | Should -Not -Throw
        }

        It "Should output to console when file write fails" {
            Mock Out-File { throw "Permission denied" }

            $output = Write-GeistLog -Message "Fallback test" 3>&1
            $output | Should -Match "Offline Log"
        }
    }

    Context "Cross-Platform Compatibility" {
        It "Should use SCRIPTGEIST_LOG_PATH environment variable when set" {
            $customPath = Join-Path $TestDrive "CustomLogs"
            $env:SCRIPTGEIST_LOG_PATH = $customPath

            Write-GeistLog -Message "Custom path test"

            $customLogFile = Join-Path $customPath "Scriptgeist.log"
            Test-Path $customLogFile | Should -Be $true
        }

        It "Should create log directory if it does not exist" {
            $newLogDir = Join-Path $TestDrive "NewLogDir"
            $env:SCRIPTGEIST_LOG_PATH = $newLogDir

            Test-Path $newLogDir | Should -Be $false

            Write-GeistLog -Message "Create dir test"

            Test-Path $newLogDir | Should -Be $true
        }
    }
}
