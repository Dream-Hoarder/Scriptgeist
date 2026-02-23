Describe "Watch-SystemIntegrity" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $alertPath = Join-Path $PSScriptRoot "..\Modules\Utility\Submit-Alert.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-SystemIntegrity.ps1"

        . $logPath
        . $notifyPath
        . $alertPath
        . $modulePath

        $script:testDir = Join-Path $TestDrive "IntegrityTests"
        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir

        Mock Invoke-ResponderFor { }
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    BeforeEach {
        if (-not (Test-Path $script:testDir)) {
            New-Item -ItemType Directory -Path $script:testDir -Force | Out-Null
        }
        $global:Scriptgeist_SystemIntegrityRunning = $false
    }

    Context "Parameter Validation" {
        It "Should accept RescanIntervalMinutes parameter" {
            { Watch-SystemIntegrity -RescanIntervalMinutes 5 } | Should -Not -Throw
        }

        It "Should validate RescanIntervalMinutes range (1-60)" {
            { Watch-SystemIntegrity -RescanIntervalMinutes 0 } | Should -Throw
            { Watch-SystemIntegrity -RescanIntervalMinutes 61 } | Should -Throw
        }

        It "Should accept AttentionOnly switch" {
            { Watch-SystemIntegrity -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-SystemIntegrity -Category $cat } | Should -Not -Throw
            }
        }

        It "Should reject invalid Category values" {
            { Watch-SystemIntegrity -Category "Invalid" } | Should -Throw
        }

        It "Should accept CustomPaths parameter" {
            { Watch-SystemIntegrity -CustomPaths @($script:testDir) } | Should -Not -Throw
        }

        It "Should accept SkipInitialScan switch" {
            { Watch-SystemIntegrity -SkipInitialScan } | Should -Not -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-SystemIntegrityPaths function" {
            Get-Command Get-SystemIntegrityPaths -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Test-AccessiblePaths function" {
            Get-Command Test-AccessiblePaths -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Initialize-FileHashSnapshot function" {
            Get-Command Initialize-FileHashSnapshot -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Invoke-IntegrityRescan function" {
            Get-Command Invoke-IntegrityRescan -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Stop-SystemIntegrity function" {
            Get-Command Stop-SystemIntegrity -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Path Detection" {
        It "Should return platform-appropriate paths" {
            $paths = Get-SystemIntegrityPaths

            $paths.Count | Should -BeGreaterThan 0
        }

        It "Should filter inaccessible paths" {
            $paths = @($script:testDir, "/nonexistent/path")

            $result = Test-AccessiblePaths -Paths $paths -Category "Passive"

            $result | Should -Contain $script:testDir
            $result | Should -Not -Contain "/nonexistent/path"
        }

        It "Should return empty array when no paths accessible" {
            $paths = @("/nonexistent/path")

            $result = Test-AccessiblePaths -Paths $paths -Category "Passive"

            $result.Count | Should -Be 0
        }
    }

    Context "Hash Snapshot" {
        It "Should create hash snapshot for files" {
            $testFile = Join-Path $script:testDir "test.txt"
            "original content" | Set-Content $testFile

            $result = Initialize-FileHashSnapshot -Paths @($script:testDir) -Category "Passive"

            $result.Count | Should -BeGreaterThan 0
            $result.ContainsKey($testFile) | Should -Be $true
        }

        It "Should store hash and metadata" {
            $testFile = Join-Path $script:testDir "test.txt"
            "test" | Set-Content $testFile

            $result = Initialize-FileHashSnapshot -Paths @($script:testDir) -Category "Passive"

            $result[$testFile].Hash | Should -Not -BeNullOrEmpty
            $result[$testFile].Length | Should -BeGreaterThan 0
        }

        It "Should handle empty directories" {
            $emptyDir = Join-Path $script:testDir "empty"
            New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null

            $result = Initialize-FileHashSnapshot -Paths @($emptyDir) -Category "Passive"

            $result.Count | Should -Be 0
        }
    }

    Context "Integrity Detection" {
        It "Should detect file modification" {
            $testFile = Join-Path $script:testDir "modified.txt"
            "original" | Set-Content $testFile

            $snapshot = Initialize-FileHashSnapshot -Paths @($script:testDir) -Category "Passive"

            "modified content" | Set-Content $testFile

            Mock Submit-Alert { }

            $result = Invoke-IntegrityRescan -Paths @($script:testDir) -FileHashes $snapshot -Category "Passive"

            Should -Invoke Submit-Alert -Times 1
        }

        It "Should detect new files" {
            $snapshot = @{}

            $testFile = Join-Path $script:testDir "new.txt"
            "new file" | Set-Content $testFile

            Mock Submit-Alert { }

            $result = Invoke-IntegrityRescan -Paths @($script:testDir) -FileHashes $snapshot -Category "Passive"

            Should -Invoke Submit-Alert -Times 1
        }

        It "Should not alert on unchanged files" {
            $testFile = Join-Path $script:testDir "unchanged.txt"
            "unchanged content" | Set-Content $testFile

            $snapshot = Initialize-FileHashSnapshot -Paths @($script:testDir) -Category "Passive"

            Mock Submit-Alert { }

            $result = Invoke-IntegrityRescan -Paths @($script:testDir) -FileHashes $snapshot -Category "Passive"

            Should -Invoke Submit-Alert -Times 0
        }
    }

    Context "Error Handling" {
        It "Should handle file read errors gracefully" {
            Mock Get-FileHash { throw "Access denied" }

            $snapshot = Initialize-FileHashSnapshot -Paths @($script:testDir) -Category "Passive"

            $snapshot | Should -Not -Be $null
        }

        It "Should handle missing paths gracefully" {
            { Watch-SystemIntegrity -CustomPaths @("/nonexistent") } | Should -Not -Throw
        }
    }

    Context "Stop Control" {
        It "Should have stop function" {
            $global:Scriptgeist_SystemIntegrityRunning = $true

            Stop-SystemIntegrity

            $global:Scriptgeist_SystemIntegrityRunning | Should -Be $false
        }
    }
}
