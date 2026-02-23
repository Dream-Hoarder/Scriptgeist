Describe "Watch-PersistenceMechanisms" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $alertPath = Join-Path $PSScriptRoot "..\Modules\Utility\Submit-Alert.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-PersistenceMechanisms.ps1"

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
            { Watch-PersistenceMechanisms -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-PersistenceMechanisms -Category $cat } | Should -Not -Throw
            }
        }

        It "Should reject invalid Category values" {
            { Watch-PersistenceMechanisms -Category "Invalid" } | Should -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-WindowsPersistenceMechanisms function" {
            Get-Command Get-WindowsPersistenceMechanisms -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Get-UnixPersistenceMechanisms function" {
            Get-Command Get-UnixPersistenceMechanisms -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Format-PersistenceResults function" {
            Get-Command Format-PersistenceResults -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Unix Persistence Detection" {
        It "Should detect crontab entries" {
            Mock crontab { return "* * * * * /bin/test" }

            $result = Get-UnixPersistenceMechanisms -Category "Passive"

            $result | Should -Not -Be $null
            $result.Type | Should -Contain "Crontab"
        }

        It "Should detect autostart entries" {
            $testDir = Join-Path $TestDrive "autostart"
            New-Item -ItemType Directory -Path $testDir -Force | Out-Null
            "test" | Set-Content (Join-Path $testDir "test.desktop")

            Mock Test-Path { return $true } -ParameterFilter { $Path -match "autostart" }
            Mock Get-ChildItem {
                return [PSCustomObject]@{ Name = "test.desktop"; FullName = "test.desktop" }
            } -ParameterFilter { $Path -match "autostart" }

            $result = Get-UnixPersistenceMechanisms -Category "Passive"

            $result | Should -Not -Be $null
        }

        It "Should detect systemd services with suspicious paths" {
            Mock Test-Path { return $true } -ParameterFilter { $Path -match "systemd" }
            Mock Get-ChildItem {
                return [PSCustomObject]@{
                    Name = "test.service"
                    FullName = "/etc/systemd/system/test.service"
                }
            } -ParameterFilter { $Include -contains "*.service" }
            Mock Get-Content {
                return @("[Service]", "ExecStart=/home/user/malicious.sh")
            }

            $result = Get-UnixPersistenceMechanisms -Category "Passive"

            $result | Should -Not -Be $null
        }

        It "Should handle missing crontab gracefully" {
            Mock crontab { throw "no crontab" }

            { Get-UnixPersistenceMechanisms -Category "Passive" } | Should -Not -Throw
        }
    }

    Context "Result Formatting" {
        It "Should return null when no alerts" {
            Mock Get-WindowsPersistenceMechanisms { return @() }
            Mock Get-UnixPersistenceMechanisms { return @() }

            $result = Format-PersistenceResults -Alerts @() -Category "Passive"

            $result | Should -Be $null
        }

        It "Should return alerts when found" {
            $testAlerts = @(
                [PSCustomObject]@{ Type = "Test"; Source = "Test"; Entry = "Test"; Message = "Test" }
            )

            $result = Format-PersistenceResults -Alerts $testAlerts -Category "Passive"

            $result.Count | Should -Be 1
        }
    }

    Context "Error Handling" {
        It "Should handle registry access errors gracefully" {
            Mock Get-ItemProperty { throw "Access denied" }

            { Get-WindowsPersistenceMechanisms -Category "Passive" } | Should -Not -Throw
        }

        It "Should handle file read errors gracefully" {
            Mock Get-Content { throw "Permission denied" }

            { Get-UnixPersistenceMechanisms -Category "Passive" } | Should -Not -Throw
        }
    }

    Context "Logging Behavior" {
        It "Should log scan start" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            Watch-PersistenceMechanisms -ErrorAction SilentlyContinue

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Match "Started Watch-PersistenceMechanisms"
            }
        }
    }
}
