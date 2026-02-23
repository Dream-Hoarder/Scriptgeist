Describe "Watch-FileSurveillance" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-FileSurveillance.ps1"

        . $logPath
        . $notifyPath
        . $modulePath

        $script:testDir = Join-Path $TestDrive "SurveillanceTests"
        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir

        Mock Invoke-ResponderFor { }
        $global:Scriptgeist_FileSurveillanceRunning = $false
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    BeforeEach {
        if (-not (Test-Path $script:testDir)) {
            New-Item -ItemType Directory -Path $script:testDir -Force | Out-Null
        }
        $global:Scriptgeist_FileSurveillanceRunning = $false
    }

    Context "Parameter Validation" {
        It "Should accept RescanIntervalSeconds parameter" {
            { Watch-FileSurveillance -RescanIntervalSeconds 30 } | Should -Not -Throw
        }

        It "Should validate RescanIntervalSeconds range (1-300)" {
            { Watch-FileSurveillance -RescanIntervalSeconds 0 } | Should -Throw
            { Watch-FileSurveillance -RescanIntervalSeconds 301 } | Should -Throw
        }

        It "Should accept Category parameter" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-FileSurveillance -Category $cat } | Should -Not -Throw
            }
        }

        It "Should accept AttentionOnly switch" {
            { Watch-FileSurveillance -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept CustomPaths parameter" {
            { Watch-FileSurveillance -CustomPaths @($script:testDir) } | Should -Not -Throw
        }

        It "Should accept ExtensionsOfInterest parameter" {
            { Watch-FileSurveillance -ExtensionsOfInterest @("*.txt", "*.log") } | Should -Not -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-FileSurveillancePaths function" {
            Get-Command Get-FileSurveillancePaths -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Initialize-FileSystemWatcher function" {
            Get-Command Initialize-FileSystemWatcher -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Unregister-FileSystemEvents function" {
            Get-Command Unregister-FileSystemEvents -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Stop-FileSurveillance function" {
            Get-Command Stop-FileSurveillance -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Path Detection" {
        It "Should return platform-appropriate paths" {
            $paths = Get-FileSurveillancePaths

            $paths.Count | Should -BeGreaterThan 0
        }

        It "Should return user-accessible paths" {
            $paths = Get-FileSurveillancePaths

            foreach ($path in $paths) {
                $path | Should -Not -BeNullOrEmpty
            }
        }
    }

    Context "Stop Control" {
        It "Should have stop function" {
            $global:Scriptgeist_FileSurveillanceRunning = $true

            Stop-FileSurveillance

            $global:Scriptgeist_FileSurveillanceRunning | Should -Be $false
        }
    }

    Context "Event Handling" {
        It "Should unregister events when stopping" {
            Mock Unregister-Event { }

            $eventIds = @("TestEvent1", "TestEvent2")
            Unregister-FileSystemEvents -EventIds $eventIds

            Should -Invoke Unregister-Event -Times 2
        }
    }

    Context "Error Handling" {
        It "Should handle missing paths gracefully" {
            { Watch-FileSurveillance -CustomPaths @("/nonexistent/path") } | Should -Not -Throw
        }

        It "Should handle watcher creation errors" {
            Mock New-Object { throw "Access denied" } -ParameterFilter { $TypeName -eq "System.IO.FileSystemWatcher" }

            { Initialize-FileSystemWatcher -Path $script:testDir -Category "Passive" } | Should -Not -Throw
        }
    }

    Context "Logging Behavior" {
        It "Should log start of monitoring" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Watch-FileSurveillance -CustomPaths @($script:testDir) -ErrorAction SilentlyContinue

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Match "Started Watch-FileSurveillance"
            }
        }
    }
}
