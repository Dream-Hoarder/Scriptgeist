Describe "Submit-Alert" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Utility\Submit-Alert.ps1"

        . $logPath
        . $notifyPath
        . $modulePath

        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir

        Mock Invoke-ResponderFor { }
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Parameter Validation" {
        It "Should require Message parameter" {
            { Submit-Alert } | Should -Throw
        }

        It "Should accept optional Source parameter" {
            $result = Submit-Alert -Message "Test" -Source "TestSource"
            $result.Source | Should -Be "TestSource"
        }

        It "Should default Source to Scriptgeist" {
            $result = Submit-Alert -Message "Test"
            $result.Source | Should -Be "Scriptgeist"
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                $result = Submit-Alert -Message "Test" -Category $cat
                $result.Category | Should -Be $cat
            }
        }

        It "Should reject invalid Category values" {
            { Submit-Alert -Message "Test" -Category "Invalid" } | Should -Throw
        }

        It "Should accept Title parameter" {
            $result = Submit-Alert -Message "Test" -Title "Custom Title"
            $result.Success | Should -Be $true
        }

        It "Should accept Responder parameter" {
            $result = Submit-Alert -Message "Test" -Responder "Watch-ProcessAnomalies"
            Should -Invoke Invoke-ResponderFor -Times 1
        }
    }

    Context "Logging Behavior" {
        It "Should log alert to Scriptgeist.log" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"
            $testMessage = "Alert test $(Get-Random)"

            Submit-Alert -Message $testMessage

            $content = Get-Content $logFile -Raw
            $content | Should -Match $testMessage
        }

        It "Should include timestamp in log" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Submit-Alert -Message "Timestamp test"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]'
        }

        It "Should include Source in formatted message" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Submit-Alert -Message "Source test" -Source "CustomSource"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[CustomSource\]'
        }

        It "Should include Category in formatted message" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Submit-Alert -Message "Category test" -Category "Interactive"

            $content = Get-Content $logFile -Tail 1
            $content | Should -Match '\[Interactive\]'
        }
    }

    Context "Notification Behavior" {
        BeforeEach {
            Mock Show-GeistNotification { }
        }

        It "Should show notification when Attention is set" {
            Submit-Alert -Message "Attention test" -Attention

            Should -Invoke Show-GeistNotification -Times 1
        }

        It "Should not show notification when Attention is not set" {
            Submit-Alert -Message "No attention test"

            Should -Invoke Show-GeistNotification -Times 0
        }

        It "Should use Title parameter for notification when provided" {
            Submit-Alert -Message "Title test" -Attention -Title "Custom Title"

            Should -Invoke Show-GeistNotification -ParameterFilter {
                $Title -eq "Custom Title"
            }
        }

        It "Should use Source for notification title when Title not provided" {
            Submit-Alert -Message "Source title test" -Attention -Source "MySource"

            Should -Invoke Show-GeistNotification -ParameterFilter {
                $Title -eq "MySource"
            }
        }
    }

    Context "Remedial Actions" {
        It "Should trigger remedial action in Remedial category with ShouldProcess" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Submit-Alert -Message "Remedial test" -Category "Remedial" -ShouldProcess -Confirm:$false

            $content = Get-Content $logFile -Raw
            $content | Should -Match "Remedial"
        }

        It "Should not trigger remedial action in Passive category" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"
            Remove-Item $logFile -Force -ErrorAction SilentlyContinue

            Submit-Alert -Message "Passive test" -Category "Passive" -ShouldProcess

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Not -Match "\[Remedial\] Action triggered"
            }
        }
    }

    Context "Output" {
        It "Should return PSCustomObject with Success property" {
            $result = Submit-Alert -Message "Output test"

            $result | Should -BeOfType [PSCustomObject]
            $result.Success | Should -Be $true
        }

        It "Should include Timestamp in output" {
            $result = Submit-Alert -Message "Timestamp output test"

            $result.Timestamp | Should -Not -BeNullOrEmpty
        }

        It "Should include Message in output" {
            $testMessage = "Output message test"
            $result = Submit-Alert -Message $testMessage

            $result.Message | Should -Be $testMessage
        }
    }

    Context "Error Handling" {
        It "Should return Success false on error" {
            Mock Write-GeistLog { throw "Test error" }

            $result = Submit-Alert -Message "Error test"

            $result.Success | Should -Be $false
        }

        It "Should include Error property on failure" {
            Mock Write-GeistLog { throw "Test error message" }

            $result = Submit-Alert -Message "Error test"

            $result.Error | Should -Not -BeNullOrEmpty
        }
    }
}
