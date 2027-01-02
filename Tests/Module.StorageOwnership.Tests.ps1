Describe 'Module storage ownership' -Skip:(-not $IsWindows) {
    BeforeAll {
        $manifest = Join-Path $PSScriptRoot '..\TechToolbox.psd1'
        . (Join-Path $PSScriptRoot '..\Private\Loader\Assert-TTLegacyStoragePath.ps1')
        . (Join-Path $PSScriptRoot '..\Private\Logging\Write-Log.ps1')
        . (Join-Path $PSScriptRoot '..\Private\AI\Get-TTAgentPostflightDecision.ps1')
    }

    It 'refuses a process-only LOCALAPPDATA before import initializes anything' {
        $before = $env:LOCALAPPDATA
        $oldLegacy = $env:TT_LocalDataRoot
        $redirect = Join-Path $TestDrive 'new-profile'
        try {
            $env:LOCALAPPDATA = $redirect
            { Import-Module $manifest -Force -ErrorAction Stop } | Should -Throw '*GC_LOCALAPPDATA_ROOT_MISMATCH*'
            Test-Path -LiteralPath $redirect | Should -BeFalse
            $env:TT_LocalDataRoot | Should -Be $oldLegacy
        }
        finally {
            $env:LOCALAPPDATA = $before
        }
    }

    It 'admits a missing disjoint output but refuses a junction with a missing descendant' {
        $target = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'target')).FullName
        $alias = (New-Item -ItemType Junction -Path (Join-Path $TestDrive 'alias') -Target $target).FullName
        $output = Join-Path $target 'missing\result.log'
        { Assert-TTLegacyStoragePath -Path $output -File } | Should -Not -Throw
        { Assert-TTLegacyStoragePath -Path (Join-Path $alias 'missing\result.log') -File } |
            Should -Throw '*GC_RESERVED_NAMESPACE_LEGACY_WRITE_REFUSED*'
        Test-Path -LiteralPath $output | Should -BeFalse
    }

    It 'refuses a configured log hard link without appending to either name' {
        $original = Join-Path $TestDrive 'protected.txt'
        $alias = Join-Path $TestDrive 'configured.log'
        [IO.File]::WriteAllText($original, 'unchanged')
        $null = New-Item -ItemType HardLink -Path $alias -Target $original
        $previousLog = $script:log
        try {
            $script:log = @{ logFile = $alias; enableConsole = $false }
            $warnings = @()
            Write-Log -Level Info -Message 'must not append' -WarningVariable warnings -WarningAction SilentlyContinue
            "$warnings" | Should -Match 'Cannot modify a hard-linked file in place'
            [IO.File]::ReadAllText($original) | Should -BeExactly 'unchanged'
            [IO.File]::ReadAllText($alias) | Should -BeExactly 'unchanged'
        }
        finally { $script:log = $previousLog }
    }

    It 'refuses postflight replacement through a junction without creating a stage' {
        $target = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'status-target')).FullName
        $alias = (New-Item -ItemType Junction -Path (Join-Path $TestDrive 'status-alias') -Target $target).FullName
        $original = Join-Path $target 'current-status.json'
        [IO.File]::WriteAllText($original, (@{
            ProcessId = 23; RunId = 'matching'; PostflightStarted = $true; PostflightCompleted = $false
            TerminalCode = 'COMPLETED'; TerminalState = 'Completed'; Phase = 'Postflight'; LastProgressUtc = ''
            CurrentOperation = ''; CurrentToolName = ''; CurrentOperationStartedUtc = $null
        } | ConvertTo-Json -Compress))
        $before = [IO.File]::ReadAllText($original)
        $result = Get-TTAgentPostflightDecision -RuntimeStatusPath (Join-Path $alias 'current-status.json') `
            -ProcessId 23 -RunId matching -FinalizeArtifact -WarningVariable refused -WarningAction SilentlyContinue
        "$refused" | Should -Match 'GC_RESERVED_NAMESPACE_LEGACY_WRITE_REFUSED'
        $result.PostflightCompleted | Should -BeFalse
        [IO.File]::ReadAllText($original) | Should -BeExactly $before
        @(Get-ChildItem -LiteralPath $target -Force).Count | Should -Be 1
    }
}
