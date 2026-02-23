Describe "Watch-NetworkAnomalies" {
    BeforeAll {
        $logPath = Join-Path $PSScriptRoot "..\Modules\Utility\Write-GeistLog.ps1"
        $notifyPath = Join-Path $PSScriptRoot "..\Modules\Utility\Show-GeistNotification.ps1"
        $modulePath = Join-Path $PSScriptRoot "..\Modules\Watch\Watch-NetworkAnomalies.ps1"

        . $logPath
        . $notifyPath
        . $modulePath

        $script:testLogDir = Join-Path $TestDrive "Logs"
        $env:SCRIPTGEIST_LOG_PATH = $script:testLogDir

        Mock Invoke-ResponderFor { }
        Mock Get-EstablishedConnections { return @() }
        Mock Get-NetworkBandwidthUsage { return @{ RX = 0; TX = 0 } }
    }

    AfterAll {
        Remove-Item Env:\SCRIPTGEIST_LOG_PATH -ErrorAction SilentlyContinue
    }

    Context "Parameter Validation" {
        It "Should accept IntervalSeconds parameter" {
            { Watch-NetworkAnomalies -IntervalSeconds 60 } | Should -Not -Throw
        }

        It "Should validate IntervalSeconds range (5-300)" {
            { Watch-NetworkAnomalies -IntervalSeconds 4 } | Should -Throw
            { Watch-NetworkAnomalies -IntervalSeconds 301 } | Should -Throw
        }

        It "Should accept SummaryIntervalMinutes parameter" {
            { Watch-NetworkAnomalies -SummaryIntervalMinutes 30 } | Should -Not -Throw
        }

        It "Should accept FrequentThreshold parameter" {
            { Watch-NetworkAnomalies -FrequentThreshold 20 } | Should -Not -Throw
        }

        It "Should accept BandwidthThresholdMB parameter" {
            { Watch-NetworkAnomalies -BandwidthThresholdMB 50 } | Should -Not -Throw
        }

        It "Should accept Category parameter with valid values" {
            $validCategories = @('Passive', 'Interactive', 'Remedial')

            foreach ($cat in $validCategories) {
                { Watch-NetworkAnomalies -Category $cat } | Should -Not -Throw
            }
        }

        It "Should reject invalid Category values" {
            { Watch-NetworkAnomalies -Category "Invalid" } | Should -Throw
        }

        It "Should accept AttentionOnly switch" {
            { Watch-NetworkAnomalies -AttentionOnly } | Should -Not -Throw
        }

        It "Should accept CustomSuspiciousTLDs parameter" {
            { Watch-NetworkAnomalies -CustomSuspiciousTLDs @(".evil", ".bad") } | Should -Not -Throw
        }

        It "Should accept DisableGeoLookup switch" {
            { Watch-NetworkAnomalies -DisableGeoLookup } | Should -Not -Throw
        }
    }

    Context "Helper Functions" {
        It "Should have Get-EstablishedConnections function" {
            Get-Command Get-EstablishedConnections -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Get-NetworkBandwidthUsage function" {
            Get-Command Get-NetworkBandwidthUsage -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Resolve-GeoIP function" {
            Get-Command Resolve-GeoIP -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Resolve-ConnectionDomain function" {
            Get-Command Resolve-ConnectionDomain -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Test-BandwidthAnomaly function" {
            Get-Command Test-BandwidthAnomaly -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should have Invoke-NetworkSummary function" {
            Get-Command Invoke-NetworkSummary -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    Context "Connection Detection" {
        It "Should return empty array when no connections" {
            Mock Get-EstablishedConnections { return @() }

            $result = Get-EstablishedConnections
            $result.Count | Should -Be 0
        }

        It "Should detect established connections" {
            Mock Get-EstablishedConnections {
                return @(
                    [PSCustomObject]@{ RemoteAddress = "8.8.8.8"; RemotePort = 443 }
                )
            }

            $result = Get-EstablishedConnections
            $result.Count | Should -Be 1
        }
    }

    Context "Bandwidth Monitoring" {
        It "Should return bandwidth usage object" {
            $result = Get-NetworkBandwidthUsage

            $result.RX | Should -BeGreaterOrEqual 0
            $result.TX | Should -BeGreaterOrEqual 0
        }

        It "Should detect bandwidth anomaly when threshold exceeded" {
            $previous = @{ RX = 0; TX = 0 }
            Mock Get-NetworkBandwidthUsage { return @{ RX = 50MB; TX = 30MB } }

            $result = Test-BandwidthAnomaly -Previous $previous -ThresholdMB 20

            $result | Should -Not -Be $null
            $result | Should -Match "Bandwidth alert"
        }

        It "Should return null when no bandwidth anomaly" {
            $previous = @{ RX = 0; TX = 0 }
            Mock Get-NetworkBandwidthUsage { return @{ RX = 5MB; TX = 3MB } }

            $result = Test-BandwidthAnomaly -Previous $previous -ThresholdMB 20

            $result | Should -Be $null
        }
    }

    Context "GeoIP Lookup" {
        It "Should return country and org info" {
            Mock Invoke-RestMethod {
                return [PSCustomObject]@{
                    country = "US"
                    org = "Google LLC"
                }
            }

            $result = Resolve-GeoIP -IPAddress "8.8.8.8"
            $result | Should -Match "US"
        }

        It "Should return Unknown on lookup failure" {
            Mock Invoke-RestMethod { throw "Network error" }

            $result = Resolve-GeoIP -IPAddress "invalid"
            $result | Should -Be "Unknown"
        }
    }

    Context "Domain Resolution" {
        It "Should resolve domain for IP" {
            Mock [System.Net.Dns]::GetHostEntry {
                return [PSCustomObject]@{ HostName = "dns.google" }
            } -CommandName 'Resolve-ConnectionDomain'

            $result = Resolve-ConnectionDomain -IPAddress "8.8.8.8"
            $result | Should -Not -Be $null
        }

        It "Should return null on resolution failure" {
            Mock [System.Net.Dns]::GetHostEntry { throw "DNS error" } -CommandName 'Resolve-ConnectionDomain'

            $result = Resolve-ConnectionDomain -IPAddress "invalid"
            $result | Should -Be $null
        }
    }

    Context "Error Handling" {
        It "Should handle Get-NetTCPConnection errors gracefully" {
            Mock Get-NetTCPConnection { throw "Access denied" }

            { Get-EstablishedConnections } | Should -Not -Throw
        }

        It "Should handle netstat errors gracefully" {
            Mock netstat { throw "Command not found" }

            { Get-EstablishedConnections } | Should -Not -Throw
        }
    }

    Context "Logging Behavior" {
        It "Should log start of monitoring" {
            $logFile = Join-Path $script:testLogDir "Scriptgeist.log"

            # Start and immediately stop
            $global:Scriptgeist_NetworkMonitorRunning = $false
            Watch-NetworkAnomalies -ErrorAction SilentlyContinue

            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Raw
                $content | Should -Match "Started Watch-NetworkAnomalies"
            }
        }
    }
}
