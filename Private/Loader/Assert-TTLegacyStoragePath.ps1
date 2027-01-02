function Assert-TTLegacyStoragePath {
    param([Parameter(Mandatory)][string]$Path, [switch]$File, [switch]$InPlace)

    if (-not $IsWindows) { return }

    $diagnostic = 'GC_RESERVED_NAMESPACE_LEGACY_WRITE_REFUSED'
    $profile = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')
    if ($profile -notmatch '^[A-Za-z]:[\\/]') {
        throw 'GC_RESERVED_NAMESPACE_UNAVAILABLE: Windows LocalAppData is not a local DOS path.'
    }
    if ($Path -notmatch '^[A-Za-z]:[\\/]') {
        throw "${diagnostic}: Expected a fully qualified local storage path."
    }

    $full = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
    $reserved = [IO.Path]::Combine($profile, 'TechToolbox.GovernedStorage.v1')
    $comparison = [StringComparison]::OrdinalIgnoreCase
    if ($full.Equals($reserved, $comparison) -or $full.StartsWith($reserved + '\', $comparison) -or
        $reserved.StartsWith($full.TrimEnd('\') + '\', $comparison)) {
        throw "${diagnostic}: Legacy storage overlaps the reserved governed namespace: '$full'."
    }

    # Check both chains even when a leaf is missing. Never follow a redirected ancestor.
    foreach ($candidate in @($full, $reserved)) {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($candidate))
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) {
            throw "${diagnostic}: Expected a fixed local drive: '$candidate'."
        }
        $chain = [Collections.Generic.Stack[string]]::new()
        for ($entry = $candidate; $entry; $entry = [IO.Path]::GetDirectoryName($entry)) {
            $chain.Push($entry)
        }
        foreach ($entry in $chain) {
            $parent = [IO.Path]::GetDirectoryName($entry)
            $leaf = [IO.Path]::GetFileName($entry)
            if ($parent -and ($leaf.EndsWith('.') -or $leaf.EndsWith(' ') -or
                $leaf.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0)) {
                throw "${diagnostic}: Noncanonical storage name: '$entry'."
            }
            try { $attributes = [IO.File]::GetAttributes($entry) }
            catch [IO.FileNotFoundException] { break }
            catch [IO.DirectoryNotFoundException] { break }
            catch [IO.IOException], [UnauthorizedAccessException] {
                throw [UnauthorizedAccessException]::new("${diagnostic}: Cannot verify '$entry'.", $_.Exception)
            }
            $directory = -not ($File -and $candidate -eq $full -and $entry -eq $full)
            if (($attributes -band ([IO.FileAttributes]'ReparsePoint, Offline, Device')) -or
                [bool]($attributes -band [IO.FileAttributes]::Directory) -ne $directory) {
                throw "${diagnostic}: Redirected or unexpected storage object: '$entry'."
            }
            if ($InPlace -and -not $directory -and
                (Get-Item -LiteralPath $entry -Force -ErrorAction Stop).LinkType -eq 'HardLink') {
                throw "${diagnostic}: Cannot modify a hard-linked file in place: '$entry'."
            }
            if ($parent) {
                try {
                    $named = [IO.Directory]::EnumerateFileSystemEntries($parent, $leaf) |
                        Where-Object { [IO.Path]::GetFileName($_).Equals($leaf, $comparison) } | Select-Object -First 1
                }
                catch [IO.IOException], [UnauthorizedAccessException] {
                    throw [UnauthorizedAccessException]::new("${diagnostic}: Cannot verify the name of '$entry'.", $_.Exception)
                }
                if (-not $named) { throw "${diagnostic}: Storage path uses an alias: '$entry'." }
            }
        }
    }
}

function Resolve-TTLocalDataRoot {
    if (-not $IsWindows) { return (Join-Path $env:LOCALAPPDATA 'TechToolbox') }

    $profile = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')
    if ($profile -notmatch '^[A-Za-z]:[\\/]') {
        throw 'GC_RESERVED_NAMESPACE_UNAVAILABLE: Windows LocalAppData is not a local DOS path.'
    }
    if ($env:LOCALAPPDATA -notmatch '^[A-Za-z]:[\\/]' -or
        -not [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($env:LOCALAPPDATA)).Equals(
            [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($profile)),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'GC_LOCALAPPDATA_ROOT_MISMATCH: LOCALAPPDATA disagrees with Windows LocalAppData. Restore the inherited Windows profile environment and start a fresh PowerShell process.'
    }

    $root = Join-Path $profile 'TechToolbox'
    foreach ($directory in @($root, (Join-Path $root 'Config'), (Join-Path $root 'Logs'), (Join-Path $root 'Exports'))) {
        Assert-TTLegacyStoragePath -Path $directory
    }
    Assert-TTLegacyStoragePath -Path (Join-Path $root 'Config\config.secrets.json') -File
    Assert-TTLegacyStoragePath -Path (Join-Path $root 'Artifacts\agent-runtime\current-status.json') -File
    return $root
}
