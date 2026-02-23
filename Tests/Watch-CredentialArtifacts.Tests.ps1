Describe "Watch-CredentialArtifacts" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-CredentialArtifacts.ps1"

        . $logPath
        . $notifyPath
        . $modulePath

        $script:testDir = Join-Path $TestDrive "CredentialTests"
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

        Get-ChildItem $script:testDir -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse
    }

    Context "Parameter Validation" {
        It "Should accept AttentionOnly switch" {
            { Watch-CredentialArtifacts -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept OutputPrompt switch" {
            Mock Read-Host { return "5" }
            { Watch-CredentialArtifacts -OutputPrompt } | Should -Not -Throw
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-CredentialArtifacts -Category $cat } | Should -Not -Throw
            }
        }

        It "Should reject invalid Category values" {
            { Watch-CredentialArtifacts -Category "Invalid" } | Should -Throw
        }

        It "Should accept CustomPaths parameter" {
            { Watch-CredentialArtifacts -CustomPaths @($script:testDir) } | Should -Not -Throw
        }

        It "Should accept MaxFileSizeMB parameter" {
            { Watch-CredentialArtifacts -MaxFileSizeMB 10 } | Should -Not -Throw
        }
    }

    Context "Credential Detection" {
        It "Should detect password in JSON file" {
            $testFile = Join-Path $script:testDir "config.json"
            '{"password": "secret123"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir) -AttentionOnly

            $result | Should -Not -Be $null
            $result.Count | Should -BeGreaterOrEqual 1
            $result[0].Keyword | Should -Be "password"
        }

        It "Should detect API key in text file" {
            $testFile = Join-Path $script:testDir "settings.txt"
            "apikey=mysecretkey123456" | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -Not -Be $null
            $result[0].Keyword | Should -Be "apikey"
        }

        It "Should detect private key in config file" {
            $testFile = Join-Path $script:testDir "app.conf"
            "private_key=ABCDEF12345678901234567890" | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -Not -Be $null
            $result[0].Keyword | Should -Be "private_key"
        }

        It "Should redact credentials in output" {
            $testFile = Join-Path $script:testDir "secrets.json"
            '{"password": "mysecretpassword123"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result[0].Line | Should -Not -Match "mysecretpassword123"
            $result[0].Line | Should -Match "\*\*\*"
        }

        It "Should not detect short values" {
            $testFile = Join-Path $script:testDir "short.txt"
            "password=abc" | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -Be $null
        }

        It "Should return null when no credentials found" {
            $testFile = Join-Path $script:testDir "clean.txt"
            "This is a clean file with no secrets" | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -Be $null
        }
    }

    Context "File Filtering" {
        It "Should skip files larger than MaxFileSizeMB" {
            Mock Get-ChildItem {
                return [PSCustomObject]@{
                    FullName = "large.json"
                    Length = 10MB + 1
                    Name = "large.json"
                }
            } -ParameterFilter { $Include }

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir) -MaxFileSizeMB 5

            $result | Should -Be $null
        }

        It "Should scan specified file extensions" {
            $jsonFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $jsonFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -Not -Be $null
        }
    }

    Context "Logging Behavior" {
        It "Should log scan start" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Watch-CredentialArtifacts -CustomPaths @($script:testDir) -ErrorAction SilentlyContinue

            $content = Get-Content $logFile -Raw -ErrorAction SilentlyContinue
            $content | Should -Match "Started Watch-CredentialArtifacts"
        }

        It "Should log findings" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"
            $testFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $testFile

            Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $content = Get-Content $logFile -Raw -ErrorAction SilentlyContinue
            $content | Should -Match "Credential"
        }
    }

    Context "Helper Functions" {
        It "Should have Get-CredentialScanPaths function" {
            Get-Command Get-CredentialScanPaths -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Scan-FileForCredentials function" {
            Get-Command Scan-FileForCredentials -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Format-CredentialScanResult function" {
            Get-Command Format-CredentialScanResult -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Export-CredentialAlerts function" {
            Get-Command Export-CredentialAlerts -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Error Handling" {
        It "Should handle unreadable files gracefully" {
            Mock Get-Content { throw "Permission denied" }

            $testFile = Join-Path $script:testDir "unreadable.json"
            "test" | Set-Content $testFile

            { Watch-CredentialArtifacts -CustomPaths @($script:testDir) } | Should -Not -Throw
        }

        It "Should handle invalid paths gracefully" {
            { Watch-CredentialArtifacts -CustomPaths @("/nonexistent/path") } | Should -Not -Throw
        }
    }

    Context "Output Format" {
        It "Should return PSCustomObject array on findings" {
            $testFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result | Should -BeOfType [PSCustomObject]
        }

        It "Should include File property in results" {
            $testFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result.File | Should -Not -BeNullOrEmpty
        }

        It "Should include Keyword property in results" {
            $testFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result.Keyword | Should -Not -BeNullOrEmpty
        }

        It "Should include Timestamp property in results" {
            $testFile = Join-Path $script:testDir "test.json"
            '{"password": "secret12345"}' | Set-Content $testFile

            $result = Watch-CredentialArtifacts -CustomPaths @($script:testDir)

            $result.Timestamp | Should -Not -BeNullOrEmpty
        }
    }
}
