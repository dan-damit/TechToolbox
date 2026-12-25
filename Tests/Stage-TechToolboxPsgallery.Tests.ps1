Describe 'Stage-TechToolboxPsgallery exclusion enforcement' {
    BeforeAll {
        $script:stageScript = Join-Path $PSScriptRoot '..\packaging\Stage-TechToolboxPsgallery.ps1'
        $script:fixtureRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-stage-fixture-' + [guid]::NewGuid().ToString('N'))
        $script:agentPublish = Join-Path $fixtureRoot 'publish-agent'
        $script:adapterPublish = Join-Path $fixtureRoot 'publish-adapter'
        $script:moduleRoot = Join-Path $fixtureRoot 'module'
        $script:firstStage = Join-Path $fixtureRoot 'stage-one'
        $script:secondStage = Join-Path $fixtureRoot 'stage-two'

        foreach ($directory in @($script:agentPublish, $script:adapterPublish, $script:moduleRoot, (Join-Path $script:moduleRoot 'Config'), (Join-Path $script:moduleRoot 'Out'), (Join-Path $script:moduleRoot 'Tests'), (Join-Path $script:moduleRoot 'src'), (Join-Path $script:moduleRoot 'KeepDir'), (Join-Path $script:moduleRoot 'test-output'))) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
        }
        New-Item -ItemType Directory -Path (Join-Path $script:moduleRoot 'TestResults') -Force | Out-Null

        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'Config\config.secrets.example.json') -Value '{}' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'Config\config.json') -Value '{"settings":{"agent":{"mcp":{"servers":[]}}}}' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'TopKeep.txt') -Value 'top keep' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'Out\excluded.txt') -Value 'excluded' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'Tests\excluded.txt') -Value 'excluded' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'src\excluded.txt') -Value 'excluded' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'test-output\evidence.txt') -Value 'development evidence' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'TestResults\regression.trx') -Value 'test output' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:moduleRoot 'KeepDir\similar.pdb') -Value 'similar' -Encoding utf8
        foreach ($name in @('.gitattributes', '.gitignore', '.gitmodules', 'global.json', 'TechToolbox.sln')) {
            Set-Content -LiteralPath (Join-Path $script:moduleRoot $name) -Value $name -Encoding utf8
            Set-Content -LiteralPath (Join-Path $script:moduleRoot 'KeepDir' $name) -Value "nested $name" -Encoding utf8
        }

        $agentFiles = @(
            'TechToolbox.Agent.dll',
            'Microsoft.Data.Sqlite.dll',
            'SQLitePCLRaw.core.dll',
            'SQLitePCLRaw.provider.e_sqlite3.dll',
            'SQLitePCLRaw.batteries_v2.dll',
            'TechToolbox.Agent.deps.json',
            'TechToolbox.Agent.runtimeconfig.json',
            'TechToolbox.Agent.pdb',
            'TechToolbox.Agent.SemanticIndexing.pdb',
            'TechToolbox.Agent.SemanticIndexing.dll'
        )
        foreach ($name in $agentFiles) {
            Set-Content -LiteralPath (Join-Path $script:agentPublish $name) -Value $name -Encoding utf8
        }

        $nativeDirectory = Join-Path $script:agentPublish 'runtimes\win-x64\native'
        New-Item -ItemType Directory -Path $nativeDirectory -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $nativeDirectory 'e_sqlite3.dll') -Value 'native sqlite' -Encoding utf8

        Set-Content -LiteralPath (Join-Path $script:adapterPublish 'TechToolbox.LocalMcpAdapter.dll') -Value 'adapter' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $script:adapterPublish 'TechToolbox.LocalMcpAdapter.pdb') -Value 'adapter pdb' -Encoding utf8

        $script:exclusions = @(
            'Out',
            'Tests',
            'src',
            'test-output',
            '.gitattributes',
            '.gitignore',
            '.gitmodules',
            'global.json',
            'TechToolbox.sln',
            'AgentRuntime/TechToolbox.Agent/TechToolbox.Agent.pdb',
            'AgentRuntime/TechToolbox.Agent/TechToolbox.Agent.SemanticIndexing.pdb',
            'AgentRuntime/TechToolbox.LocalMcpAdapter/TechToolbox.LocalMcpAdapter.pdb'
        )
    }

    AfterAll {
        Remove-Item -LiteralPath $script:fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'removes explicitly excluded Agent PDB artifacts and preserves similar filenames' {
        & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $script:firstStage -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish

        Test-Path -LiteralPath (Join-Path $script:firstStage 'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.pdb') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:firstStage 'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.SemanticIndexing.pdb') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:firstStage 'KeepDir\similar.pdb') | Should -BeTrue
    }

    It 'removes explicitly excluded adapter PDB artifacts' {
        Test-Path -LiteralPath (Join-Path $script:firstStage 'AgentRuntime\TechToolbox.LocalMcpAdapter\TechToolbox.LocalMcpAdapter.pdb') | Should -BeFalse
    }

    It 'preserves required Agent and managed SQLite artifacts' {
        $required = @(
            'TechToolbox.Agent.dll',
            'Microsoft.Data.Sqlite.dll',
            'SQLitePCLRaw.core.dll',
            'SQLitePCLRaw.provider.e_sqlite3.dll',
            'SQLitePCLRaw.batteries_v2.dll',
            'TechToolbox.Agent.deps.json',
            'TechToolbox.Agent.runtimeconfig.json'
        )
        foreach ($name in $required) {
            Test-Path -LiteralPath (Join-Path $script:firstStage ("AgentRuntime\TechToolbox.Agent\$name")) -PathType Leaf | Should -BeTrue
        }
    }

    It 'preserves the required native SQLite dependency' {
        Test-Path -LiteralPath (Join-Path $script:firstStage 'AgentRuntime\TechToolbox.Agent\runtimes\win-x64\native\e_sqlite3.dll') -PathType Leaf | Should -BeTrue
    }

    It 'keeps top-level directory exclusions effective' {
        foreach ($name in @('Out', 'Tests', 'src', 'test-output', 'TestResults')) {
            Test-Path -LiteralPath (Join-Path $script:firstStage $name) | Should -BeFalse
        }
    }

    It 'removes the five exact root metadata files and preserves nested same-name files' {
        foreach ($name in @('.gitattributes', '.gitignore', '.gitmodules', 'global.json', 'TechToolbox.sln')) {
            Test-Path -LiteralPath (Join-Path $script:firstStage $name) | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $script:firstStage 'KeepDir' $name) -PathType Leaf | Should -BeTrue
        }
    }

    It 'keeps nested file exclusions effective' {
        foreach ($name in @(
            'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.pdb',
            'AgentRuntime\TechToolbox.Agent\TechToolbox.Agent.SemanticIndexing.pdb',
            'AgentRuntime\TechToolbox.LocalMcpAdapter\TechToolbox.LocalMcpAdapter.pdb'
        )) {
            Test-Path -LiteralPath (Join-Path $script:firstStage $name) | Should -BeFalse
        }
    }

    It 'rejects escaping exclusion paths and does not affect files outside the stage' {
        $outside = Join-Path $script:fixtureRoot 'outside.keep'
        Set-Content -LiteralPath $outside -Value 'outside' -NoNewline -Encoding utf8
        $invalidStage = Join-Path $script:fixtureRoot 'invalid-stage'

        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $invalidStage -ExclusionList @('../outside.keep') -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*traversal*'

        Get-Content -LiteralPath $outside -Raw | Should -Be 'outside'
    }

    It 'refuses an existing unowned destination and preserves its sentinel' {
        $unowned = Join-Path $script:fixtureRoot 'unowned-stage'
        New-Item -ItemType Directory -Path $unowned -Force | Out-Null
        $sentinel = Join-Path $unowned 'sentinel.txt'
        Set-Content -LiteralPath $sentinel -Value 'preserved' -NoNewline -Encoding utf8

        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $unowned -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*existing unowned*'

        Get-Content -LiteralPath $sentinel -Raw | Should -Be 'preserved'
    }

    It 'refuses filesystem root destinations' {
        $root = [System.IO.Path]::GetPathRoot($script:fixtureRoot)
        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $root -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*filesystem roots*'
    }

    It 'refuses repository and publish-source destination overlaps' {
        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $script:moduleRoot -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*overlaps protected*'

        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $script:agentPublish -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*overlaps protected*'
    }

    It 'refuses evidence-directory destination overlaps' {
        $evidenceRoot = Join-Path $script:moduleRoot 'test-output'
        $destination = Join-Path $evidenceRoot 'new-stage'
        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $destination -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*overlaps protected*'
    }

    It 'refuses reparse-point destination ancestors and preserves the sentinel' {
        $junctionParent = Join-Path $script:fixtureRoot 'junction-parent'
        $junctionTarget = Join-Path $script:fixtureRoot 'junction-target'
        New-Item -ItemType Directory -Path $junctionTarget -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $junctionTarget 'sentinel.txt') -Value 'preserved' -NoNewline -Encoding utf8

        try {
            New-Item -ItemType Junction -Path $junctionParent -Target $junctionTarget -ErrorAction Stop | Out-Null
        }
        catch {
            Set-ItResult -Skipped -Because 'This host could not create a safe junction fixture.'
            return
        }

        $destination = Join-Path $junctionParent 'stage'
        { & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $destination -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish } |
            Should -Throw '*reparse-point*'

        Get-Content -LiteralPath (Join-Path $junctionTarget 'sentinel.txt') -Raw | Should -Be 'preserved'
    }

    It 'produces consistent repeated staging inventories' {
        $repeatOne = Join-Path $script:fixtureRoot 'repeat-one'
        $repeatTwo = Join-Path $script:fixtureRoot 'repeat-two'
        $first = & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $repeatOne -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish
        $second = & $script:stageScript -ModuleRoot $script:moduleRoot -DestinationStagePath $repeatTwo -ExclusionList $script:exclusions -AgentPublishDirectory $script:agentPublish -LocalMcpAdapterPublishDirectory $script:adapterPublish

        $first.FileCount | Should -Be $second.FileCount
        ($first.Files -join "`n") | Should -BeExactly ($second.Files -join "`n")
    }
}

# SIG # Begin signature block
# MIImyAYJKoZIhvcNAQcCoIImuTCCJrUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC5A1bbhCQooVpR
# j3X8ZFPFW4RiOjf7uxwpo0h++A/X5aCCIFgwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCA9
# 6x6zILpcn4lZDpJGZ/mBXxFY6tOiXGbGGjg9dQxjPDANBgkqhkiG9w0BAQEFAASC
# AYCedisjqEX6V1/Mkm4N4bFXCUHBjkXJfO3gZ+zDqE0CWTw1RoZZaB+g6cEB5Q0E
# efvCRtTrxxgPJqlQ6sXs3QJED5rJIcy4wdfdErj6+LNb4DlJ/kKnC9idPivDPBHl
# CqzuotktqikctaNqb9g7+uP572cVQCFDuYO+Qe5Zk0pa1KcUHa2OJgxgOu5lKwFI
# CMYToBPpxYpdkDQyB0WRYhrUA+yUde1Nvv7BQe+c7JfwdkW2ZYr/mOg97PMVCbig
# AJak3w57RQKpZrejPG0zwHPiXtuYRXLTmVPJu2hGAlqqo2kCaGzQf/B+UG1rRaGr
# xbIubgWsKYjD3m+yH9wyMhfBHmomm6NY/nPzE4em4VKmLPceAi6Lhi7csNrFsl3o
# wUr3d2i8YmLZnQSSr7arbeO1i/Zo/ehXrfo+vinQRSivANsrJN7mJKybFeHe+Qs1
# TdL4LCLRGvg52mdwd3qe/5tMj+sQtr2HxOb2V9XmHFspUpWdU/IzBKzui4zAenBZ
# cS+hggMmMIIDIgYJKoZIhvcNAQkGMYIDEzCCAw8CAQEwfTBpMQswCQYDVQQGEwJV
# UzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRy
# dXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExAhAI
# T9wzT35FTtvDD4/5khg1MA0GCWCGSAFlAwQCAQUAoGkwGAYJKoZIhvcNAQkDMQsG
# CSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjI1MDMyNjM4WjAvBgkqhkiG
# 9w0BCQQxIgQgY/g/r2eNPRKTpF3dJJHBNFcQQLO5MOwnlYW+j6/ibmMwDQYJKoZI
# hvcNAQEBBQAEggIAlL8puPX3CZIhLAfH7Yxs3NbTZUPvQC/V+zjJ4xBy4t3vpaRa
# /iZnQLtCwO1inkv3cmpbn5SQq2oYogKTthjs76FbyRYP8SsP4XoRQvLSb8WYavLO
# KfyrGd2bOa3uoXr178YF8h2DbsNRSFj4xU/4yIvxnuqLJpPiYMZsu35gPXGNJfZX
# GHZ9KlxXp+lA7N7Aw2oIsz0EI066GfD+HXlkd9lHtnyWbvFIA2jTb3B43N2T4fR8
# UEjOgLmSFzXl5Hj3WqX2UsqyBf5lf9VDmiSR8z817X3+6FrZrk281gTnsV0vWoLa
# rCS9Yjzq23VG78ZdQAkDMcddMOx2qb4LQNcuOLmCIeuNETkCrgGBC5aIl/twikWi
# 7tOrS3pcf1QLysTlX/h1gnJFyZvHZ37wz/vbcAY98OBPBU/zCVIsHqNqps1O0IWL
# i/aqJ0GzJiEN2/csOnepPRaX211SuzsuVkdM0sJ4mbtI2I5LuCZ0p9mbjoA0Je4f
# prXE8oZJTT+GqP0dhxf8yltFeIEdp+f65nbAe9VWNcnlDQhtE7tuCXUO/l3chPiL
# 4uKgahHvL00tbMNr1Rhs3abk75KIlnHOb0miu7dYf9DC2MmM3q80FHF787b/UOlD
# 7ff0zN5Hfx5eLK7QNXgLkqmxQ5pc/EPObeCeaQaYVCOnDVpVFw7xVCCL8Jc=
# SIG # End signature block
