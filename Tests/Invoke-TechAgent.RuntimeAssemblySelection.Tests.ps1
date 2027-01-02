Describe 'Invoke-TechAgent runtime assembly selection' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Support\Import-TTInvokeTechAgentPrivateHelpers.ps1')

        function New-TestRuntimeLayout {
            param(
                [Parameter(Mandatory = $true)][string]$Root,
                [Parameter(Mandatory = $true)][hashtable]$Files
            )

            foreach ($relativePath in $Files.Keys) {
                $fullPath = Join-Path $Root $relativePath
                $directory = Split-Path -Parent $fullPath
                if (-not (Test-Path -LiteralPath $directory)) {
                    [void](New-Item -ItemType Directory -Path $directory -Force)
                }

                Set-Content -LiteralPath $fullPath -Value 'stub assembly payload' -NoNewline -Encoding utf8
            }
        }

        function Set-TestRuntimeTimestamp {
            param(
                [Parameter(Mandatory = $true)][string]$Root,
                [Parameter(Mandatory = $true)][string]$RelativePath,
                [Parameter(Mandatory = $true)][datetime]$Timestamp
            )

            $fullPath = Join-Path $Root $RelativePath
            [System.IO.File]::SetLastWriteTimeUtc($fullPath, $Timestamp)
        }
    }

    It 'refuses a different loaded runtime in both public entrypoints before initialization' {
        $repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
        $runtime = Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $repoRoot
        $runtime | Should -Not -BeNullOrEmpty
        $fixture = Join-Path $TestDrive 'different-module'
        $packaged = Join-Path $fixture 'AgentRuntime\TechToolbox.Agent'
        $null = New-Item -ItemType Directory -Path $packaged
        Copy-Item -LiteralPath $runtime -Destination $packaged
        $job = Start-Job -ArgumentList $repoRoot, $runtime, $fixture -ScriptBlock {
            param($Repo, $Runtime, $Fixture)
            $ErrorActionPreference = 'Stop'
            . (Join-Path $Repo 'Private\AI\Resolve-TTAgentRuntimeAssemblyPath.ps1')
            . (Join-Path $Repo 'Public\AI\Invoke-TechAgent.ps1')
            . (Join-Path $Repo 'Public\AI\Test-TechAgentMcpConnection.ps1')
            $script:ModuleRoot = $Fixture
            function Get-ModuleRoot { $script:ModuleRoot }
            function Initialize-TechToolboxRuntime { throw 'TRIED_INITIALIZATION' }
            $null = [Reflection.Assembly]::LoadFrom($Runtime)
            foreach ($entrypoint in @({ Invoke-TechAgent -Prompt 'no launch' }, { Test-TechAgentMcpConnection })) {
                try { & $entrypoint; throw 'UNEXPECTED_SUCCESS' }
                catch { $_.Exception.Message }
            }
        }
        try {
            $messages = @(Receive-Job -Job $job -Wait -ErrorAction Stop)
            $messages.Count | Should -Be 2
            foreach ($message in $messages) { $message | Should -Match '^TT_AGENT_RUNTIME_IDENTITY_MISMATCH:' }
        }
        finally { Remove-Job -Job $job -Force }
    }

    It 'refuses an on-disk build that does not match the child launch identity' {
        $runtime = Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot (Join-Path $PSScriptRoot '..')
        $runtime | Should -Not -BeNullOrEmpty
        { Import-TTAgentRuntimeAssembly -AssemblyPath $runtime -ExpectedModuleVersionId ([guid]::NewGuid()) } |
            Should -Throw '*TT_AGENT_RUNTIME_IDENTITY_MISMATCH*'
    }

    It 'pins the default adapter and its manifest to the selected module, not process-wide paths' {
        $fixture = Join-Path $TestDrive 'owned-adapter'
        $directory = Join-Path $fixture 'AgentRuntime\TechToolbox.LocalMcpAdapter'
        $null = New-Item -ItemType Directory -Path $directory -Force
        $adapter = Join-Path $directory 'TechToolbox.LocalMcpAdapter.dll'
        [IO.File]::WriteAllText($adapter, 'fixture')
        $original = $env:TT_AGENT_LOCAL_MCP_ADAPTER_PATH
        try {
            $env:TT_AGENT_LOCAL_MCP_ADAPTER_PATH = Join-Path $TestDrive 'other-module\adapter.dll'
            $server = [pscustomobject]@{
                name = 'techtoolbox-local'; arguments = @('%TT_AGENT_LOCAL_MCP_ADAPTER_PATH%', '--server-name', 'techtoolbox-local')
            }
            Set-TTDefaultLocalMcpRuntime -Server $server -ModuleRoot $fixture
            $server.arguments | Should -Be @($adapter, '--server-name', 'techtoolbox-local',
                '--module-manifest', (Join-Path $fixture 'TechToolbox.psd1'))
        }
        finally { $env:TT_AGENT_LOCAL_MCP_ADAPTER_PATH = $original }
    }

    It 'selects the packaged runtime when all candidates are present' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null

        try {
            $files = @{
                'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.dll'                   = 'packaged';
                'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll' = 'published';
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll'         = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'           = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.dll')).Path

            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'selects the published Release runtime when the packaged agent is absent' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null

        try {
            $files = @{
                'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll' = 'published';
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll'         = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'           = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll')).Path

            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'prefers the non-published Release build over Debug when the packaged and published candidates are absent' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null

        try {
            $files = @{
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'   = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll')).Path

            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'uses the Debug build only as the final fallback' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null

        try {
            $files = @{
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll' = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll')).Path

            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'ignores newer timestamps and still selects the published Release runtime' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null
        $base = [DateTime]::UtcNow

        try {
            $files = @{
                'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll' = 'published';
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll'         = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'           = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(30))
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(15))
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(5))

            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'src\TechToolbox.Agent\bin\Release\net10.0\publish\TechToolbox.Agent.dll')).Path
            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'keeps the packaged runtime selected even when another candidate has a newer timestamp' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null
        $base = [DateTime]::UtcNow

        try {
            $files = @{
                'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.dll'           = 'packaged';
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'   = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(-10))
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(15))
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(30))

            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.dll')).Path
            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'prefers the Release build over a newer Debug build' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null
        $base = [DateTime]::UtcNow

        try {
            $files = @{
                'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' = 'release';
                'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll'   = 'debug'
            }

            New-TestRuntimeLayout -Root $runtimeRoot -Files $files
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(10))
            Set-TestRuntimeTimestamp -Root $runtimeRoot -RelativePath 'src\TechToolbox.Agent\bin\Debug\net10.0\TechToolbox.Agent.dll' -Timestamp ($base.AddMinutes(30))

            $expectedPath = (Resolve-Path -LiteralPath (Join-Path $runtimeRoot 'src\TechToolbox.Agent\bin\Release\net10.0\TechToolbox.Agent.dll')).Path
            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeExactly $expectedPath
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }

    It 'keeps the markdown RuntimeAssemblyPath report aligned with the selected runtime' {
        $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Public\AI\Invoke-TechAgent.ps1') -Raw
        $source | Should -Match '\$markdownRuntimeAssemblyPath = \$agentAssemblyPath'
    }

    It 'returns null when no candidate runtime assembly exists' {
        $runtimeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-runtime-selection-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeRoot -Force | Out-Null

        try {
            Resolve-TTAgentRuntimeAssemblyPath -ModuleRoot $runtimeRoot | Should -BeNullOrEmpty
        }
        finally {
            if (Test-Path -LiteralPath $runtimeRoot) {
                Remove-Item -LiteralPath $runtimeRoot -Recurse -Force
            }
        }
    }
}


# SIG # Begin signature block
# MIImyAYJKoZIhvcNAQcCoIImuTCCJrUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCPZPetg4cwknYR
# Z0KxyvxbICdoJhOn7hG3ZdiqVj8WwKCCIFgwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggZdMIIERaADAgECAhBpTFLXctn5PbJa0As3IGxtMA0GCSqG
# SIb3DQEBCwUAMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0YSBT
# eXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBDb2RlIFNpZ25pbmcgMjAyMSBD
# QTAeFw0yNjEwMDUxMzMxNDFaFw0yNzEwMDUxMzMxNDBaMIGCMQswCQYDVQQGEwJV
# UzESMBAGA1UECAwJV2lzY29uc2luMRIwEAYDVQQHDAlHcmVlbiBCYXkxHjAcBgNV
# BAoMFU9wZW4gU291cmNlIERldmVsb3BlcjErMCkGA1UEAwwiT3BlbiBTb3VyY2Ug
# RGV2ZWxvcGVyIERhbmllbCBEYW1pdDCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCC
# AYoCggGBANilePw/amtPJjQeEn4JFolWXMyIqYt6qWyV8w8x1UxEay+xJ4AXUZOZ
# x1fqS+H/rHVwW2Qt1Z2yYmYxaq5HHCUXz3KfjsvCamr7VVgytzmkJYid9ciQsZNQ
# 5ki3cwp63NUm6TsuUUln/9AzTfRDFVFQYZJWj6gSyzg8VMzd8J67YgZsb9b/gjWW
# hnP6IdHhSEYvINMKDVd4R0KCsSKPspArt5g/c/MkmqbKNa73zHfhTbJWPG+azmIN
# oEfFt8aUOp98+jsi3o6nI/vH7kT4HMm6HZrTwGPpkkWF6Y8aazCcaYP6e3skwYF6
# NNv6lbNXGNpTZZrta1kqHPaXfyK+QgjYUK2VxXivV2LuhfaeLeyq1ex2dty2U4Si
# e6zeJqihKYxDEcwUIburAZ9ei8qKugbmT0Rp9Hhn8GUl+TeJfSebnB/CpGfwU6A4
# k7MsYRBGOcpnaHAxYPLsIO+TRPjAzLU6aPSjMmMq76Mc5/vP7qJOhYcMZy5KQA5E
# QmyC7e41JQIDAQABo4IBeDCCAXQwDAYDVR0TAQH/BAIwADA9BgNVHR8ENjA0MDKg
# MKAuhixodHRwOi8vY2NzY2EyMDIxLmNybC5jZXJ0dW0ucGwvY2NzY2EyMDIxLmNy
# bDBzBggrBgEFBQcBAQRnMGUwLAYIKwYBBQUHMAGGIGh0dHA6Ly9jY3NjYTIwMjEu
# b2NzcC1jZXJ0dW0uY29tMDUGCCsGAQUFBzAChilodHRwOi8vcmVwb3NpdG9yeS5j
# ZXJ0dW0ucGwvY2NzY2EyMDIxLmNlcjAfBgNVHSMEGDAWgBTddF1MANt7n6B0yrFu
# 9zzAMsBwzTAdBgNVHQ4EFgQUXEW08OGC/PMxgp4+sfHWDuO+VlAwSwYDVR0gBEQw
# QjAIBgZngQwBBAEwNgYLKoRoAYb2dwIFAQQwJzAlBggrBgEFBQcCARYZaHR0cHM6
# Ly93d3cuY2VydHVtLnBsL0NQUzATBgNVHSUEDDAKBggrBgEFBQcDAzAOBgNVHQ8B
# Af8EBAMCB4AwDQYJKoZIhvcNAQELBQADggIBACmDxwDt3CyhNLBL/Hgcn9cnYkJa
# rOYB95K1G38KJGWxyH0ABL7+VhmG3dUsw0M3CldokOOsYglSXMBnXoDUwjbtafEH
# JJf5XkGyllKIVKVy3i2vvrdaW3GZW3aJ8h/iqPbcG3T4/ghQMxsQXvVc9JjQ0V+l
# IHIJnYDSZlcmCqVhUglgRCtV3X4Z5QaTXh+bDWz2UgP8Rh8X0vfr24e//AmoAMAm
# wsjBJh6f+VR+bcjoYZz8goqxbc14tEROzybiwcuxty46E35OaMDQbf0niBUhRsFI
# cgZ9Yc3EtENQpl539qE/G12uvVJdLN5+YGU5Eq2j3Pvi0ULEueWPHAl5BtsxL72l
# JW6ET4AWVs1GD3cS6lYXlQQfIgv3vpjry5VS3G7j2IsqjGpoz1ICFAyjpHxxdiXD
# XmIMQfPco7I5FJIZaJblehUY1Y5B7wJk7X3W822hVyi0/q3qWiJu/DENsivpC6ds
# pl/l544af0OEusv1HslZcJ7cL0hJojqaYbn21Rhp5C9pAuI7s36PbdSpXw/dIbNr
# 4QxOsA2EYBwcgYWF4wczdbsJg3KpnriFUs/dVGcYFbhqdhtPWSiXg/CyFQjdpnHS
# TsLMjqO137madchLsRR4NktGTjEiFiq4WYm9df9UImQKP1otePSdpMLjItHn/Ln/
# uzy3ZnU96zwlheYwMIIGtDCCBJygAwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkq
# hkiG9w0BAQsFADBiMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5j
# MRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBU
# cnVzdGVkIFJvb3QgRzQwHhcNMjUwNTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBp
# MQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMT
# OERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2
# IDIwMjUgQ0ExMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqY
# QXK+PEbAHKx126NGaHS0URedTa2NDZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+
# qbxeLho8I6jY3xL1IusLopuW2qftJYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB
# 3h2DZ0Mal5kYp77jYMVQXSZH++0trj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIB
# HYJBYgzWIjk8eDrYhXDEpKk7RdoX0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI
# 1I7Gb5IBZK4ivbVCiZv7PNBYqHEpNVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN2
# 0VRS3hpLgIR4hjzL0hpoYGk81coWJ+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDn
# ki7CcoKCz6eum5A19WZQHkqUJfdkDjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmS
# FTUms+wV/FbWBqi7fTJnjq3hj0XbQcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6To
# y+rN+nM8M7LnLqCrO2JP3oW//1sfuZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1Btm
# XUqEG1NqzJKS4kOmxkYp2WyODi7vQTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHR
# VHhGNKlYzyjlroPxul+bgIspzOwbtmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB
# /wQIMAYBAf8CAQAwHQYDVR0OBBYEFO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1Ud
# IwQYMBaAFOzX44LScV1kTN8uZz/nupiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNV
# HSUEDDAKBggrBgEFBQcDCDB3BggrBgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0f
# BDwwOjA4oDagNIYyaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1
# c3RlZFJvb3RHNC5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcB
# MA0GCSqGSIb3DQEBCwUAA4ICAQAXzvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBow
# f0/Dm1wGc/Do7oVMY2mhXZXjDNJQa8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEI
# UBO41P5F448rSYJ59Ib61eoalhnd6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/
# axFSgoR8n6c3nuZB9BfBwAQYK9FHaoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYf
# ctSLANEBfHU16r3J05qX3kId+ZOczgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4
# MXRJDMdTSlOLh0HCn2cQLwQCqjFbqrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i69
# 7cvaiIo2p61Ed2p8xMJb82Yosn0z4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsX
# MrS+U0yy+GWqAXam4ToWd2UQ1KYT70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7h
# AWE6bTEm4XYRkA6Tl4KSFLFk43esaUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSab
# nf7+Pu0VrFgoiovRDiyx3zEdmcif/sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rY
# krhLULy7Dc90G6e8BlqmyIjlgp2+VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2
# T7m3XDCCBrkwggShoAMCAQICEQCZo4AKJlU7ZavcboSms+o5MA0GCSqGSIb3DQEB
# DAUAMIGAMQswCQYDVQQGEwJQTDEiMCAGA1UEChMZVW5pemV0byBUZWNobm9sb2dp
# ZXMgUy5BLjEnMCUGA1UECxMeQ2VydHVtIENlcnRpZmljYXRpb24gQXV0aG9yaXR5
# MSQwIgYDVQQDExtDZXJ0dW0gVHJ1c3RlZCBOZXR3b3JrIENBIDIwHhcNMjEwNTE5
# MDUzMjE4WhcNMzYwNTE4MDUzMjE4WjBWMQswCQYDVQQGEwJQTDEhMB8GA1UEChMY
# QXNzZWNvIERhdGEgU3lzdGVtcyBTLkEuMSQwIgYDVQQDExtDZXJ0dW0gQ29kZSBT
# aWduaW5nIDIwMjEgQ0EwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCd
# I88EMCM7wUYs5zNzPmNdenW6vlxNur3rLfi+5OZ+U3iZIB+AspO+CC/bj+taJUbM
# bFP1gQBJUzDUCPx7BNLgid1TyztVLn52NKgxxu8gpyTr6EjWyGzKU/gnIu+bHAse
# 1LCitX3CaOE13rbuHbtrxF2tPU8f253QgX6eO8yTbGps1Mg+yda3DcTsOYOhSYNC
# JiL+5wnjZ9weoGRtvFgMHtJg6i671OPXIciiHO4Lwo2p9xh/tnj+JmCQEn5QU0Nx
# zrOiRna4kjFaA9ZcwSaG7WAxeC/xoZSxF1oK1UPZtKVt+yrsGKqWONoK6f5EmBOA
# VEK2y4ATDSkb34UD7JA32f+Rm0wsr5ajzftDhA5mBipVZDjHpwzv8bTKzCDUSUuU
# mPo1govD0RwFcTtMXcfJtm1i+P2UNXadPyYVKRxKQATHN3imsfBiNRdN5kiVVeqP
# 55piqgxOkyt+HkwIA4gbmSc3hD8ke66t9MjlcNg73rZZlrLHsAIV/nJ0mmgSjBI/
# TthoGJDydekOQ2tQD2Dup/+sKQptalDlui59SerVSJg8gAeV7N/ia4mrGoiez+Sq
# V3olVfxyLFt3o/OQOnBmjhKUANoKLYlKmUpKEFI0PfoT8Q1W/y6s9LTI6ekbi0ig
# EbFUIBE8KDUGfIwnisEkBw5KcBZ3XwnHmfznwlKo8QIDAQABo4IBVTCCAVEwDwYD
# VR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU3XRdTADbe5+gdMqxbvc8wDLAcM0wHwYD
# VR0jBBgwFoAUtqFUOQLDoD+Oirz61PgcptE6Dv0wDgYDVR0PAQH/BAQDAgEGMBMG
# A1UdJQQMMAoGCCsGAQUFBwMDMDAGA1UdHwQpMCcwJaAjoCGGH2h0dHA6Ly9jcmwu
# Y2VydHVtLnBsL2N0bmNhMi5jcmwwbAYIKwYBBQUHAQEEYDBeMCgGCCsGAQUFBzAB
# hhxodHRwOi8vc3ViY2Eub2NzcC1jZXJ0dW0uY29tMDIGCCsGAQUFBzAChiZodHRw
# Oi8vcmVwb3NpdG9yeS5jZXJ0dW0ucGwvY3RuY2EyLmNlcjA5BgNVHSAEMjAwMC4G
# BFUdIAAwJjAkBggrBgEFBQcCARYYaHR0cDovL3d3dy5jZXJ0dW0ucGwvQ1BTMA0G
# CSqGSIb3DQEBDAUAA4ICAQB1iFgP5Y9QKJpTnxDsQ/z0O23JmoZifZdEOEmQvo/7
# 9PQg9nLF/GJe6ZiUBEyDBHMtFRK0mXj3Qv3gL0sYXe+PPMfwmreJHvgFGWQ7Xwnf
# Mh2YIpBrkvJnjwh8gIlNlUl4KENTK5DLqsYPEtRQCw7R6p4s2EtWyDDr/M58iY2U
# BEqfUU/ujR9NuPyKk0bEcEi62JGxauFYzZ/yld13fHaZskIoq2XazjaD0pQkcQiI
# ueL0HKiohS6XgZuUtCKA7S6CHttZEsObQJ1j2s0urIDdqF7xaXFVaTHKtAuMfwi0
# jXtF3JJphrJfc+FFILgCbX/uYBPBlbBIP4Ht4xxk2GmfzMn7oxPITpigQFJFWuzT
# MUUgdRHTxaTSKRJ/6Uh7ki/pFjf9sUASWgxT69QF9Ki4JF5nBIujxZ2sOU9e1HSC
# JwOfK07t5nnzbs1LbHuAIGJsRJiQ6HX/DW1XFOlXY1rc9HufFhWU+7Uk+hFkJsfz
# qBz3pRO+5aI6u5abI4Qws4YaeJH7H7M8X/YNoaArZbV4Ql+jarKsE0+8XvC4DJB+
# IVcvC9Ydqahi09mjQse4fxfef0L7E3hho2O3bLDM6v60rIRUCi2fJT2/IRU5ohgy
# Tch4GuYWefSBsp5NPJh4QRTP9DC3gc5QEKtbrTY0Ka87Web7/zScvLmvQBm8JDFp
# DjCCBu0wggTVoAMCAQICEAhP3DNPfkVO28MPj/mSGDUwDQYJKoZIhvcNAQELBQAw
# aTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQD
# EzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1
# NiAyMDI1IENBMTAeFw0yNjA4MDUwMDAwMDBaFw0zNzExMDQyMzU5NTlaMGMxCzAJ
# BgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjE7MDkGA1UEAxMyRGln
# aUNlcnQgU0hBMjU2IFJTQTQwOTYgVGltZXN0YW1wIFJlc3BvbmRlciAyMDI2IDEw
# ggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC2e6byyf7NSvjUm0xls/04
# xjD4fAkOkbnGQi7+Wpx81iYxfzViaxSIctuH3KSl5YEYpMuFgGsA31N2D9ATMbfZ
# dw5uaAhuWevQKhDdZIB4NnqcfpfpWQXJiQnDdAElETC+bhSEvNLGbA8DtwUpFMQ4
# yyYQSPqomT92osQAv6hBi47ATZS6JfVWe6XxhF4jJZ3iSAuf2Cros1czRSmWRHqM
# v9AfGZvp8ygYElhudpQjtcPpwoOl6QrZJUyV3iINvN4cO05prGV0fkjG426xDr2d
# 3z9lcSIHkdvGPdGUrXdxfVbgOUVcp2/8ISEzwKPW++Wa+E2ujI91EZtukGWDJ/xZ
# 27k3oHKEXBRGfRTqjOU+jE3ba/5++JSE/7oNHnjs5mekExYN96LV/mxUbCKJb8pB
# NY4r3uD7hEmk/M81XhVgwDA7aMzYC3LZBg9WY5BMmbSay5ecmtJuXaB/0nKWmQmV
# ZeqTVDgsmzHP5MQuhAJkiWNuC9MmCg9TZHXbJ2/yLVSov9p16UDTLtT0+aa1vN71
# fHeu1qMLlLNB3WOB/ADCxr3S/1hxI92Z6jKgEED/btwIvbfuXkNNhg8MtDg43c4t
# MZae9FvqMOt/9PvmAxF9TNIsIFB8G6yb36ZJZGUL8N/pL971DyLXcK6HM5PYnH5X
# +eVtczhCgHCVQCF6XDAlPQIDAQABo4IBlTCCAZEwDAYDVR0TAQH/BAIwADAdBgNV
# HQ4EFgQUFMljijAu1Er7bpTz5uNAfvXszeIwHwYDVR0jBBgwFoAU729TSunkBnx6
# yuKQVvYv1Ensy04wDgYDVR0PAQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUF
# BwMIMIGVBggrBgEFBQcBAQSBiDCBhTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3Au
# ZGlnaWNlcnQuY29tMF0GCCsGAQUFBzAChlFodHRwOi8vY2FjZXJ0cy5kaWdpY2Vy
# dC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2
# MjAyNUNBMS5jcnQwXwYDVR0fBFgwVjBUoFKgUIZOaHR0cDovL2NybDMuZGlnaWNl
# cnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1
# NjIwMjVDQTEuY3JsMCAGA1UdIAQZMBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATAN
# BgkqhkiG9w0BAQsFAAOCAgEAjcU6YR6dUgrfmawJgH59KECxa9Ji8sEi2g10CBDa
# MiqsaxWyW5cwlT/6ZF5sFznazqVsoC85U9dqLOYqQwst+UQQoNlDHgKRLa3xoc+O
# ReFreFhnTXSG0Vrd2E2CZqUfm+5a+He1MJ/h+tNLuA+0Zzhn/Fo+FDYAHWZHx4R7
# 9ZsfRFYe9UiXpXBDf6DkUo183Y38NYmR/XfDYf7YZ+oR9t3flbDwK+hgGMs0gNNp
# 1w9Z2CyOyI5or/sSwomAuNQ0hWC9xoU4stD8aWsD7RkcmgVRs6vlIk3zPKQ+ylch
# eWkMlj+CoVRlFE55pv0ZWCaFt04lwP/rdGHE9qEVQZtyRE42ox7oNgC/r+Y4bSlZ
# 3dw9K2x1xLtu6PkPKeLBFjzKigwfqm3Hm+k/+lnME8F5kPZTgiy2HLEHklpryqs6
# QHnPXrRNeIzkAMyylnRN8P0wmirS0WkU+ywpEWFZ4QNg+9xS43tTuW9x0eXh7NDc
# 1P/sV+zWxHXKH8tFt1ncHdVzqrZaYPyYMLSn2TOXajveJW1L3joiQSPsWRGxkbDD
# W15jERFE4LvjnGu2O9zD1nLJSMdlYZEikl4w2w+q4IN/R+TIe0H4ngCI1moJCTbe
# vGH4punIxM1Uoi0nmX3ZK+XbRT01uowE5ViXWHng0RgsmrX/EdYUo80r3TfMlkD0
# /YMxggXGMIIFwgIBATBqMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28g
# RGF0YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBDb2RlIFNpZ25pbmcg
# MjAyMSBDQQIQaUxS13LZ+T2yWtALNyBsbTANBglghkgBZQMEAgEFAKCBhDAYBgor
# BgEEAYI3AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEE
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBF
# UdOUIDR2m7kt7XJjlMqPGbDxObpUjbfTYRDvOooCmzANBgkqhkiG9w0BAQEFAASC
# AYAGi8E3FNfZQGS7YcFSsYKFpKDs6m7PIw3KlSCckhdpMbjJQkmsqD+211Xoi/QQ
# wpCm0rSGcWvRKR+ND0p+HgHTUWR416pwIwMwIJ8uTx/tuQmO7N33Q5dna2883j1i
# 7Uo+tfodh84kNvyoPaYn6dpSPnHBFKIYR24nch672R9v4CSL9K6zHTJJwbY7pnTV
# gE45yxMIY7Bc8DprZqM9L1sMPXlPOROnbo7OXN5ZXu1g/iyiwZi2AwKd8cKcQDP4
# ot07+3804ip/X+XdImj5AtKayTg24FiBFHw/vFPrIN9TR41w3BauVwqNp4FvJNtN
# SsaP+LPH7z/KkmYsyrCn8T1L5+SEm/XZ2tVrushiClLX91HDr4s6r0qK3h8C+q5g
# DtAorJ88otZkXQNPF7Gfs4Xou/B9sa59kZ2AwZ3QqJeX8fk8MOGqIBbq2qY/Vizd
# 8sR5FH82z2d5uGk6qgJXb5q1SR6uHmhjHi4keobXbHgSOfNW0Mbz2dQIhWv6PFlD
# pmChggMmMIIDIgYJKoZIhvcNAQkGMYIDEzCCAw8CAQEwfTBpMQswCQYDVQQGEwJV
# UzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRy
# dXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExAhAI
# T9wzT35FTtvDD4/5khg1MA0GCWCGSAFlAwQCAQUAoGkwGAYJKoZIhvcNAQkDMQsG
# CSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjAzMDQyMDIxWjAvBgkqhkiG
# 9w0BCQQxIgQgYQX8UfSigDcRQE8SKCy8OgsCwCk7Y41ndPZ47+USVrUwDQYJKoZI
# hvcNAQEBBQAEggIAI9rLKZU7s+BTInysoi778qh2u3KZRTr0WnYzff+zwv++bvM0
# 8t8/+yMyOO4N+iBzQeNKPZqtP2gOcT4CQGgT1VJEMhAcW97trZZeColZkIEhrMSe
# YLUxqCj4iTqaA2A5VXM8+ESDRnb+OsO/y2u9B35IrD8ZLSl415pw4bKnHmRnP0xN
# +NnUfRMvgyVQXrE60yJet701p50NSmQGd/mYiMqldCyZgkB7bgzD0QUEt7X2hlDg
# 2/4oGEytgpABXNOeS4FeVxiq489HGKM+f6SNFK1Z2rLG31fXgQ1TrMLWoICbJE0a
# 2C0eHPx03u9neUo1hDO3qj3I4pqm3YkQUUXW/+WK3y/nU0EjM50FnwdGZ8jltlip
# YblxHLdkSmy5Fq4U9rbBXafFpyU5/5g9ocH3BC75UnyHjFvRfoSTCCvBlQpmRDl3
# +uGuviInXHzfNeHILW0aqkmJtiIJbtadgNbC76cJjcJqReNdgB9zPOcs7pWmf6xT
# kny6m165RkqI1p+/EssKGOh76gyOTJXaXC2RYpaWFzhdjhIZ+t9te1bS325MqVQg
# 1/QTpHYAtbmlBvRKpUlzjaevtUHuPno99ypprEMtGrXE6JRuCG99698d4ORc5c1T
# ia7K9xr4CujkS6QHKseE+mI+Ge0PtYYpqFSTbRi9Wgf/0T3Ft7W+xI2V6Jw=
# SIG # End signature block
