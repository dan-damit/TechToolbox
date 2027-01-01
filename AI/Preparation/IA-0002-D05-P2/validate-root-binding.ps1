[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$CandidateRoot,
  [Parameter(Mandatory)][string]$BaselineCandidateRoot,
  [Parameter(Mandatory)][string]$TaskSha256
)

$ErrorActionPreference = 'Stop'
$expectedTaskSha256 = '1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB'
if ($TaskSha256 -cne $expectedTaskSha256) { throw 'Task SHA-256 does not match this authorized validation campaign.' }

$CandidateRoot = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($CandidateRoot))
$BaselineCandidateRoot = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($BaselineCandidateRoot))
if ($CandidateRoot -ieq $BaselineCandidateRoot) { throw 'Validation candidate must be isolated from its read-only baseline.' }
if (!(Test-Path -LiteralPath $CandidateRoot -PathType Container)) { throw "Candidate root is missing: $CandidateRoot" }
if (!(Test-Path -LiteralPath $BaselineCandidateRoot -PathType Container)) { throw "Baseline candidate root is missing: $BaselineCandidateRoot" }

$project = Join-Path $CandidateRoot 'src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj'
$prep = $PSScriptRoot
$candidateProfile = Join-Path $CandidateRoot 'Preparation\D05P2\CandidateProfile.targets'
$restoreProfile = Join-Path $CandidateRoot 'Preparation\D05P2\D05P2RestoreProfile.targets'
$authorization = Join-Path $CandidateRoot 'Preparation\D05P2\D05P2RootAuthorization.props'
$manifestPath = Join-Path $CandidateRoot 'candidate-input-manifest.json'
$evidenceRoot = Join-Path $CandidateRoot 'evidence\root-binding-validation'
$dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
$outside = Join-Path $env:TEMP "IA-0002-D05-P2-Unauthorized-$([guid]::NewGuid().ToString('N'))"
$commandsPath = Join-Path $evidenceRoot 'commands.log'
$restorationPath = Join-Path $evidenceRoot 'restoration.log'
$resultsPath = Join-Path $evidenceRoot 'results.json'
$results = [Collections.Generic.List[object]]::new()

if (!(Test-Path -LiteralPath $project -PathType Leaf)) { throw "Candidate project is missing: $project" }
if (!(Test-Path -LiteralPath $dotnet -PathType Leaf)) { throw ".NET SDK host is missing: $dotnet" }
if (!(Test-Path -LiteralPath $authorization -PathType Leaf)) { throw "Candidate root authorization is missing: $authorization" }
if (Test-Path -LiteralPath $outside) { throw "External sentinel already exists: $outside" }
[void][IO.Directory]::CreateDirectory($evidenceRoot)

$env:DOTNET_CLI_HOME = Join-Path $CandidateRoot '.dotnet-cli-home'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:MSBuildEnableWorkloadResolver = 'false'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:NUGET_PACKAGES = Join-Path $CandidateRoot '.nuget\packages'
$env:NUGET_HTTP_CACHE_PATH = Join-Path $CandidateRoot '.nuget\http-cache'
$env:NUGET_PLUGINS_CACHE_PATH = Join-Path $CandidateRoot '.nuget\plugins-cache'

function Get-Sha256([string]$Path) {
  (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Assert-NoReparseAncestors([string]$Path) {
  for ($current = [IO.Path]::GetFullPath($Path); $current; $current = [IO.Path]::GetDirectoryName($current)) {
    if (!(Test-Path -LiteralPath $current)) { throw "Required path is missing: $current" }
    if ([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) {
      throw "Unexpected reparse path: $current"
    }
    if ($current -eq [IO.Path]::GetPathRoot($current)) { break }
  }
}

function Invoke-ProfileTarget(
  [string]$Name,
  [ValidateSet('compile', 'restore')][string]$Profile,
  [string]$Target,
  [string]$RootValue,
  [string]$ExpectedDiagnostic = '',
  [string[]]$ExtraProperties = @(),
  [int]$ExpectedExitCode = 0
) {
  $profilePath = if ($Profile -eq 'compile') { $candidateProfile } else { $restoreProfile }
  $cliArguments = @(
    'msbuild', $project, '-noAutoResponse', '-nologo', '-nr:false',
    '-p:TargetFramework=net10.0',
    "-p:D05P2CandidateRoot=$RootValue",
    "-p:CustomAfterMicrosoftCommonTargets=$profilePath",
    "-p:NuGetPackageRoot=$CandidateRoot\.nuget\packages\",
    "-p:IntermediateOutputPath=$CandidateRoot\compiler-output\obj\Debug\net10.0\",
    "-p:RestoreSources=$CandidateRoot\packages-feed",
    "-p:RestorePackagesPath=$CandidateRoot\.nuget\packages",
    "-p:RestoreConfigFile=$CandidateRoot\Preparation\D05P2\D05P2Offline.NuGet.Config",
    '-p:RestoreFallbackFolders=', '-p:NuGetAudit=false',
    '-p:RestoreLockedMode=true', '-p:RestorePackagesWithLockFile=true',
    '-p:RestoreEnablePackagePruning=true', '-p:EnableTargetingPackDownload=false',
    '-p:EnableRuntimePackDownload=false', '-p:DisableTransitiveFrameworkReferenceDownloads=true',
    '-p:MSBuildEnableWorkloadResolver=false', '-p:BuildProjectReferences=false',
    '-p:RunAnalyzers=false', '-p:RunAnalyzersDuringBuild=false', '-p:UseSharedCompilation=false'
  ) + $ExtraProperties + @("-target:$Target", '-v:normal')

  $logPath = Join-Path $evidenceRoot "$Name.log"
  $commandLine = (@($dotnet) + $cliArguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
  Add-Content -LiteralPath $commandsPath -Value "$Name command=$commandLine"
  Push-Location -LiteralPath $CandidateRoot
  try {
    & $dotnet @cliArguments *> $logPath
    $exitCode = $LASTEXITCODE
  }
  finally {
    Pop-Location
  }

  $log = [IO.File]::ReadAllText($logPath)
  $containsDiagnostic = !$ExpectedDiagnostic -or $log.Contains($ExpectedDiagnostic, [StringComparison]::OrdinalIgnoreCase)
  $noRestoreOrCompile = $log -notmatch 'Task "(Restore|Csc)"'
  if ($exitCode -ne $ExpectedExitCode -or !$containsDiagnostic -or !$noRestoreOrCompile) {
    throw "Validation case ${Name} failed: exit=$exitCode expected=$ExpectedExitCode diagnostic=$containsDiagnostic noRestoreOrCompile=$noRestoreOrCompile"
  }
  $externalOutputObserved = Test-Path -LiteralPath $outside
  if ($externalOutputObserved) { throw "Unauthorized external output appeared during ${Name}: $outside" }

  $result = [pscustomobject]@{
    name = $Name
    profile = $Profile
    target = $Target
    requestedRoot = $RootValue
    expectedExitCode = $ExpectedExitCode
    actualExitCode = $exitCode
    expectedDiagnostic = $ExpectedDiagnostic
    diagnosticObserved = $containsDiagnostic
    restoreOrCscTaskObserved = !$noRestoreOrCompile
    unauthorizedExternalOutputObserved = $externalOutputObserved
    log = [IO.Path]::GetFileName($logPath)
    logSha256 = Get-Sha256 $logPath
  }
  $results.Add($result)
  Add-Content -LiteralPath $commandsPath -Value "$Name exit=$exitCode sha256=$($result.logSha256)"
}

function Invoke-AuthorizationMutation(
  [string]$Name,
  [ValidateSet('missing', 'altered')][string]$Mutation,
  [string]$ExpectedDiagnostic
) {
  $backupBytes = [IO.File]::ReadAllBytes($authorization)
  $backupHash = Get-Sha256 $authorization
  $attributes = [IO.File]::GetAttributes($authorization)
  $renamedAuthorization = "$authorization.validation-backup"
  if (Test-Path -LiteralPath $renamedAuthorization) { throw "Authorization backup path already exists: $renamedAuthorization" }
  if ($Mutation -eq 'missing') {
    Move-Item -LiteralPath $authorization -Destination $renamedAuthorization
  }
  else {
    [IO.File]::WriteAllBytes($authorization, [byte[]]($backupBytes + [byte[]](10)))
  }
  try {
    Invoke-ProfileTarget $Name 'compile' 'D05P2VerifyProfile' $CandidateRoot $ExpectedDiagnostic @() 1
  }
  finally {
    if ($Mutation -eq 'missing') {
      if (Test-Path -LiteralPath $authorization) { throw "Unexpected authorization appeared during $Name." }
      Move-Item -LiteralPath $renamedAuthorization -Destination $authorization
    }
    else {
      [IO.File]::WriteAllBytes($authorization, $backupBytes)
      [IO.File]::SetAttributes($authorization, $attributes)
    }
    if ((Get-Sha256 $authorization) -cne $backupHash) { throw "Authorization restoration failed: $authorization" }
    if (Test-Path -LiteralPath $renamedAuthorization) { throw "Authorization backup remains: $renamedAuthorization" }
    Add-Content -LiteralPath $restorationPath -Value "$Name restored sha256=$backupHash attributes=$attributes"
  }
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -Depth 100
if ([IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($manifest.candidateRoot)) -ine $CandidateRoot) {
  throw 'Candidate manifest root differs from the requested validation root.'
}
$rootAuthorizationNode = ([xml](Get-Content -LiteralPath $authorization -Raw)).SelectSingleNode('/Project/ItemGroup/D05P2AuthorizedRoot')
if (!$rootAuthorizationNode -or $rootAuthorizationNode.TaskSha256 -cne $expectedTaskSha256) {
  throw 'Candidate root authorization does not contain the approved task identity.'
}
$authorizationDocument = [xml](Get-Content -LiteralPath $authorization -Raw)
$authorizedAncestorPaths = @($authorizationDocument.SelectNodes('/Project/ItemGroup/D05P2AuthorizedAncestor') |
  ForEach-Object { $_.GetAttribute('Include') })
$authorizedRoot = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($rootAuthorizationNode.Include))
if ($authorizedRoot -ine $CandidateRoot) { throw 'Candidate root differs from the authorization file.' }

$inputHashesBefore = @{}
foreach ($item in $manifest.sourceMappings) {
  $destination = Join-Path $CandidateRoot ($item.candidatePath.Replace('/', '\'))
  if (!(Test-Path -LiteralPath $destination -PathType Leaf)) { throw "Manifest input missing: $destination" }
  if ((Get-Sha256 $destination) -cne $item.sha256) { throw "Manifest input hash mismatch: $destination" }
  if (!(Test-Path -LiteralPath $item.sourcePath -PathType Leaf)) { throw "Manifest source missing: $($item.sourcePath)" }
  if ((Get-Sha256 $item.sourcePath) -cne $item.sha256) { throw "Manifest source hash mismatch: $($item.sourcePath)" }
  $inputHashesBefore[$destination] = $item.sha256
}

$testsRelative = 'src\TechToolbox.Agent\Tests'
$lockRelative = "$testsRelative\packages.lock.json"
$assetsRelative = "$testsRelative\obj\project.assets.json"
$lockHashBefore = Get-Sha256 (Join-Path $CandidateRoot $lockRelative)
$assetsHashBefore = Get-Sha256 (Join-Path $CandidateRoot $assetsRelative)
$baselineLockHash = Get-Sha256 (Join-Path $BaselineCandidateRoot $lockRelative)
$baselineAssets = Get-Content -LiteralPath (Join-Path $BaselineCandidateRoot $assetsRelative) -Raw | ConvertFrom-Json -Depth 100
$candidateAssets = Get-Content -LiteralPath (Join-Path $CandidateRoot $assetsRelative) -Raw | ConvertFrom-Json -Depth 100
$baselineGraph = ConvertTo-Json -InputObject $baselineAssets.targets -Depth 100 -Compress
$candidateGraph = ConvertTo-Json -InputObject $candidateAssets.targets -Depth 100 -Compress
$packageClosure = @($candidateAssets.targets.'net10.0'.PSObject.Properties.Name)
$metadataPackageCount = @($packageClosure | Where-Object { $_ -like 'System.Reflection.Metadata/*' }).Count
$graphMismatch = $baselineLockHash -cne $lockHashBefore -or
  $baselineGraph -cne $candidateGraph -or
  $packageClosure.Count -ne 13 -or
  $packageClosure -cnotcontains 'Newtonsoft.Json/13.0.1' -or
  $metadataPackageCount -ne 0
if ($graphMismatch) {
  throw 'Default-pruned graph or lock file differs from the measured baseline.'
}

foreach ($path in $authorizedAncestorPaths) { Assert-NoReparseAncestors $path }

Invoke-ProfileTarget 'compile-authorized-root' 'compile' 'D05P2VerifyProfile' $CandidateRoot '' @(
  "-p:D05P2AuthorizedRootPath=$CandidateRoot-Sibling",
  '-p:D05P2AuthorizedTaskSha=0000000000000000000000000000000000000000000000000000000000000000'
)
Invoke-ProfileTarget 'restore-authorized-root' 'restore' 'D05P2ValidateRestoreScope' $CandidateRoot '' @(
  "-p:D05P2AuthorizedRootPath=$CandidateRoot-Sibling",
  '-p:D05P2AuthorizedTaskSha=0000000000000000000000000000000000000000000000000000000000000000'
)
$normalizedRoot = $CandidateRoot.ToUpperInvariant().Replace('\', '/') + '/'
Invoke-ProfileTarget 'compile-normalized-root' 'compile' 'D05P2VerifyProfile' $normalizedRoot
Invoke-ProfileTarget 'restore-normalized-root' 'restore' 'D05P2ValidateRestoreScope' $normalizedRoot

$rootDiagnostic = 'D05 P2 candidate root authorization rejected'
Invoke-ProfileTarget 'compile-incorrect-root' 'compile' 'D05P2VerifyProfile' "$CandidateRoot-Unauthorized" $rootDiagnostic @() 1
Invoke-ProfileTarget 'restore-sibling-prefix' 'restore' 'D05P2ValidateRestoreScope' "$CandidateRoot-Sibling" $rootDiagnostic @() 1
$relativeTraversalRoot = '..\' + [IO.Path]::GetFileName($CandidateRoot)
Invoke-ProfileTarget 'compile-relative-traversal' 'compile' 'D05P2VerifyProfile' $relativeTraversalRoot $rootDiagnostic @() 1
Invoke-ProfileTarget 'restore-unauthorized-absolute' 'restore' 'D05P2ValidateRestoreScope' "$CandidateRoot-Unauthorized" $rootDiagnostic @() 1
Invoke-ProfileTarget 'compile-root-property-substitution' 'compile' 'D05P2VerifyProfile' "$CandidateRoot-Unauthorized" $rootDiagnostic @(
  "-p:_D05P2AuthorizedRoot=$CandidateRoot-Sibling\",
  '-p:_D05P2RequestedRootAuthorized=true'
) 1
Invoke-ProfileTarget 'restore-root-property-substitution' 'restore' 'D05P2ValidateRestoreScope' "$CandidateRoot-Unauthorized" $rootDiagnostic @(
  "-p:_D05P2AuthorizedRoot=$CandidateRoot-Sibling\",
  "-p:_D05P2RestoreRoot=$CandidateRoot-Sibling\",
  '-p:_D05P2RestoreInScope=true'
) 1
Invoke-ProfileTarget 'compile-authorization-property-substitution' 'compile' 'D05P2VerifyProfile' "$CandidateRoot-Sibling" $rootDiagnostic @(
  "-p:D05P2AuthorizedRootPath=$CandidateRoot-Sibling",
  "-p:D05P2AuthorizedTaskSha=$expectedTaskSha256",
  "-p:_D05P2AuthorizedRoot=$CandidateRoot-Sibling\",
  '-p:_D05P2RequestedRootAuthorized=true'
) 1
Invoke-ProfileTarget 'restore-authorization-property-substitution' 'restore' 'D05P2ValidateRestoreScope' "$CandidateRoot-Sibling" $rootDiagnostic @(
  "-p:D05P2AuthorizedRootPath=$CandidateRoot-Sibling",
  "-p:D05P2AuthorizedTaskSha=$expectedTaskSha256",
  "-p:_D05P2AuthorizedRoot=$CandidateRoot-Sibling\",
  '-p:_D05P2RequestedRootAuthorized=true',
  "-p:_D05P2RestoreRoot=$CandidateRoot-Sibling\",
  '-p:_D05P2RestoreInScope=true'
) 1

Invoke-ProfileTarget 'compile-unauthorized-nuget-output' 'compile' 'D05P2VerifyProfile' $CandidateRoot `
  'candidate-local NuGet package root' @("-p:NuGetPackageRoot=$outside\packages\") 1
Invoke-ProfileTarget 'compile-unauthorized-intermediate-output' 'compile' 'D05P2VerifyProfile' $CandidateRoot `
  'authorized candidate-local intermediate directory' @("-p:IntermediateOutputPath=$outside\obj\Debug\net10.0\") 1
Invoke-ProfileTarget 'restore-unauthorized-feed' 'restore' 'D05P2ValidateRestoreScope' $CandidateRoot `
  'authorized root, exact net10.0 test project' @("-p:RestoreSources=$outside\feed") 1
Invoke-ProfileTarget 'restore-unauthorized-package-output' 'restore' 'D05P2ValidateRestoreScope' $CandidateRoot `
  'authorized root, exact net10.0 test project' @("-p:RestorePackagesPath=$outside\packages") 1

Invoke-AuthorizationMutation 'missing-authorization' 'missing' 'MSB4019'
Invoke-AuthorizationMutation 'altered-authorization' 'altered' 'root authorization binding SHA-256 mismatch'

$testDirectory = Join-Path $CandidateRoot $testsRelative
$testBackup = Join-Path $evidenceRoot 'tests-restoration-backup'
$outsideTests = Join-Path $BaselineCandidateRoot $testsRelative
if (Test-Path -LiteralPath $testBackup) { throw "Reparse backup path already exists: $testBackup" }
Assert-NoReparseAncestors $testDirectory
$testTreeHashes = @{}
Get-ChildItem -LiteralPath $testDirectory -Recurse -File -Force | ForEach-Object {
  $testTreeHashes[$_.FullName] = (Get-Sha256 $_.FullName)
}
Move-Item -LiteralPath $testDirectory -Destination $testBackup
try {
  New-Item -ItemType Junction -Path $testDirectory -Target $outsideTests | Out-Null
  if (!([IO.File]::GetAttributes($testDirectory) -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Validation junction was not created as a reparse point.'
  }
  Invoke-ProfileTarget 'compile-reparse-source-redirection' 'compile' 'D05P2VerifyProfile' $CandidateRoot `
    'reparse path rejected' @() 1
}
finally {
  if (Test-Path -LiteralPath $testDirectory) {
    if (!([IO.File]::GetAttributes($testDirectory) -band [IO.FileAttributes]::ReparsePoint)) {
      throw "Refusing to remove a non-reparse validation path: $testDirectory"
    }
    [IO.Directory]::Delete($testDirectory)
  }
  if (!(Test-Path -LiteralPath $testBackup -PathType Container)) { throw "Reparse backup is missing: $testBackup" }
  Move-Item -LiteralPath $testBackup -Destination $testDirectory
  foreach ($path in $testTreeHashes.Keys) {
    if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Sha256 $path) -cne $testTreeHashes[$path]) {
      throw "Reparse probe restoration mismatch: $path"
    }
  }
  Add-Content -LiteralPath $restorationPath -Value "compile-reparse-source-redirection restored source tree files=$($testTreeHashes.Count)"
}

$candidateReparsePoints = @(Get-ChildItem -LiteralPath $CandidateRoot -Recurse -Force -Attributes ReparsePoint)
if ($candidateReparsePoints.Count -gt 0) {
  throw 'Fresh candidate retains a reparse point after validation.'
}
if ((Get-Sha256 $authorization) -cne ($manifest.sourceMappings | Where-Object candidatePath -eq 'Preparation/D05P2/D05P2RootAuthorization.props').sha256) {
  throw 'Root authorization bytes were not restored to their manifest identity.'
}
foreach ($path in $inputHashesBefore.Keys) {
  if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Sha256 $path) -cne $inputHashesBefore[$path]) {
    throw "Candidate input was not restored: $path"
  }
}
$lockedEvidenceChanged = (Get-Sha256 (Join-Path $CandidateRoot $lockRelative)) -cne $lockHashBefore -or
  (Get-Sha256 (Join-Path $CandidateRoot $assetsRelative)) -cne $assetsHashBefore
if ($lockedEvidenceChanged) {
  throw 'Locked dependency evidence changed during guard validation.'
}
$restorationLogHash = $null
if (Test-Path -LiteralPath $restorationPath) { $restorationLogHash = Get-Sha256 $restorationPath }
if (Test-Path -LiteralPath $outside) { throw "Unauthorized external output appeared: $outside" }

$resultDocument = [ordered]@{
  schema = 'techtoolbox.ia-0002.d05.p2.root-binding-validation.v1'
  taskSha256 = $expectedTaskSha256
  candidateRoot = $CandidateRoot
  rootAuthorizationSha256 = (Get-Sha256 $authorization)
  candidateManifestSha256 = (Get-Sha256 $manifestPath)
  sourceMappingsVerified = $true
  sourceMappingCount = @($manifest.sourceMappings).Count
  candidateProfileSha256 = (Get-Sha256 $candidateProfile)
  restoreProfileSha256 = (Get-Sha256 $restoreProfile)
  rootBindingSha256 = (Get-Sha256 (Join-Path $CandidateRoot 'Preparation\D05P2\D05P2RootBinding.targets'))
  explicitCaseDriverSha256 = (Get-Sha256 (Join-Path $prep 'ExplicitCaseDriver.cs'))
  validationScriptSha256 = (Get-Sha256 $PSCommandPath)
  packageClosure = $packageClosure
  candidateReparsePointCount = $candidateReparsePoints.Count
  lockSha256 = $lockHashBefore
  assetsSha256 = $assetsHashBefore
  operations = 'MSBuild guard targets only; no Restore, Compile, Csc, tests, or discovery'
  cases = $results
  restorationLogSha256 = $restorationLogHash
}
[IO.File]::WriteAllText($resultsPath, ($resultDocument | ConvertTo-Json -Depth 50), [Text.UTF8Encoding]::new($false))
if (Test-Path -LiteralPath $commandsPath) {
  $resultDocument['commandsLogSha256'] = Get-Sha256 $commandsPath
  [IO.File]::WriteAllText($resultsPath, ($resultDocument | ConvertTo-Json -Depth 50), [Text.UTF8Encoding]::new($false))
}
Write-Output "Root-binding validation passed. Cases=$($results.Count) Results=$resultsPath"

# SIG # Begin signature block
# MIImyAYJKoZIhvcNAQcCoIImuTCCJrUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC0TjcavgY6kvZY
# 4towBCVWQi54vDhxkdrmhfimW/Oxb6CCIFgwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAn
# BtcWTGLceWYO4vmTzEaPzDsh6TKcd1g0nIfILNa5VjANBgkqhkiG9w0BAQEFAASC
# AYAM1+3RNlWnC65NVxizKmIIWVRjqMqfPE6ck9uzq0f4GF6EHxlY9LforeD57Vkp
# toaNv5zm1QwV9owYmeflcLm3qdZ1VsGb5DFp+bdhKv+jS8t5STT7B3q4E//fDO/f
# xqau1aMpE5oirvFuHo9mK46D15KiRd36cffdx/1jN58X58991KKQpvsmdpVRgBPy
# Ak0NKUU8ybxcGbhJVABYZi96cCcjynwtu0SPBBoTiiaKbUxVSnmYV9tiN/7luImA
# le3Zi2hJEVDqapkKnpeQGNNmuQCs6qSntPU37wz4n3scAGlfCKnfxCxPk4UsZQMR
# QiYDowLPpbkHh5/PQ2I9Ne22xE4BJ8N65pYiycF0DKKDzDCjfsEeU0t83VlvV3Ua
# AB23I64wCg/p1pIwsYP6fysCb7L2EOAnafuaQJeWeYdQrxL1Bw/1uKIoE6dXwwup
# Vl/nyU0ip5pKbeQlaLoS/MNlKuXInbZS24PumleOvQ7JXCXvWQO+06oszGAQ15TT
# CbmhggMmMIIDIgYJKoZIhvcNAQkGMYIDEzCCAw8CAQEwfTBpMQswCQYDVQQGEwJV
# UzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRy
# dXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExAhAI
# T9wzT35FTtvDD4/5khg1MA0GCWCGSAFlAwQCAQUAoGkwGAYJKoZIhvcNAQkDMQsG
# CSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjcwMTAxMDUyOTI0WjAvBgkqhkiG
# 9w0BCQQxIgQgf2HVbPu8IVPuohl3jsruFGvucF9KG1GppHPkFdu4WB8wDQYJKoZI
# hvcNAQEBBQAEggIARfG3VMUTujxr+sjKC9oG7+4fMvvctMuh9GyLmSQJUJZe7XAH
# yfHAD3Df1V6oa7/dI8Hcgzj6JpcDhzJj5kaFKxeiBwRUPmnt6ezGsR7YfrvxuYR0
# XMxfgisNpNcmxfHgxSkIanC5JeQ72jYlQfKBRwn2RM4Fzw5UtZdPUy9DB6xHvWgD
# Z4GrzWYpH6uPZ2PdZvuWubAkF9GMG3aFy+xvDFIdWF0mMF6XmbdGvNNVTcuRdMbk
# oyLPTsXJJJqN4J0CE9/dDYXQgveYfEXDzbLbacaX2l58jkIBf4azsAM21HmTE68U
# sOpzp7AIOuhaPewdloYaeHeCp1fYiqecpmco/ZAh/eo+6wKAYLH4HxCjS+296NzE
# e6Dvjwk+k8mEmPPyasqdEMF+2dUnAlXWeH1u+vw3FuRsthpKuQdfmbQ0dluuekxA
# 6VEKB5TUoc+ZTz2wPtskHQ7SIj9fgFz9U5u8XPLCfAuVr2IP40VQUu3F6wj4yPIY
# HMY9kQUFjdBwasIhhZnqUKliegJAQBNq9a40333MB/MqPjvCn5ww5Hn/AYtpJ1d5
# uKvUd7vTzDdQ1dJ0bYBSE/9h1itJdwF1HBW85Z/NyK06INbUoRMwGRqadcojSW2j
# zM7STTJNWzfzK0vazX66g9XWSfjnr90x50pe1Ts6WxPYjpfieLWS/+ig5UY=
# SIG # End signature block
