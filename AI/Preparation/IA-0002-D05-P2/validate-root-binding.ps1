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
