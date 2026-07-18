[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Version,
    [Parameter(Mandatory = $true)] [string] $RepositoryOwner,
    [Parameter(Mandatory = $true)] [string] $RepositoryName,
    [Parameter(Mandatory = $true)] [string] $SignToolPath,
    [Parameter(Mandatory = $true)] [string] $SignCertificateThumbprint,
    [Parameter(Mandatory = $true)] [string] $SignTimestampUrl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$assetName = 'DuskFlowFence-Setup-x64.exe'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$artifactsRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot 'artifacts'))
. (Join-Path $PSScriptRoot 'Release-Common.ps1')
. (Join-Path $PSScriptRoot 'Release-Governance.ps1')

function Invoke-DuskFlowFenceDotNet {
    param(
        [Parameter(Mandatory = $true)] [string] $WorkingDirectory,
        [Parameter(Mandatory = $true)] [string[]] $Arguments
    )

    Push-Location $WorkingDirectory
    try {
        & $script:dotNetPath @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet $($Arguments[0]) failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}

function Assert-DuskFlowFenceTrxComplete {
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $SuiteName
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$SuiteName TRX result is missing."
    }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($Path, $settings)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
    }
    finally {
        $reader.Dispose()
    }
    $counters = $document.SelectSingleNode(
        "//*[local-name()='ResultSummary']/*[local-name()='Counters']")
    if ($null -eq $counters) {
        throw "$SuiteName TRX has no ResultSummary/Counters."
    }
    $values = @{}
    foreach ($name in @('total', 'executed', 'notExecuted', 'skipped', 'inconclusive')) {
        $attribute = $counters.Attributes[$name]
        if ($null -eq $attribute) {
            if ($name -in @('total', 'executed')) {
                throw "$SuiteName TRX is missing counter $name."
            }
            $values[$name] = 0
            continue
        }
        $parsed = 0
        if (-not [int]::TryParse(
                $attribute.Value,
                [Globalization.NumberStyles]::None,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed) -or $parsed -lt 0) {
            throw "$SuiteName TRX counter $name is invalid."
        }
        $values[$name] = $parsed
    }
    if ($values.total -le 0 -or $values.total -ne $values.executed -or
        $values.notExecuted -ne 0 -or $values.skipped -ne 0 -or
        $values.inconclusive -ne 0) {
        throw "$SuiteName did not execute every test: $($values | ConvertTo-Json -Compress)"
    }
}

function Assert-DuskFlowFenceNoVulnerablePackages {
    param([Parameter(Mandatory = $true)] [string] $WorkingDirectory)

    Push-Location $WorkingDirectory
    try {
        $output = @(& $script:dotNetPath list DuskFlowFence.sln package `
                --vulnerable --include-transitive --no-restore `
                --format json --output-version 1 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "NuGet vulnerability audit failed:`n$($output -join "`n")"
        }
    }
    finally {
        Pop-Location
    }
    try {
        $report = ($output -join "`n") | ConvertFrom-Json
    }
    catch {
        throw "NuGet vulnerability audit did not return valid JSON: $($_.Exception.Message)"
    }
    $found = [Collections.Generic.List[string]]::new()
    foreach ($project in @($report.projects)) {
        foreach ($framework in @($project.frameworks)) {
            foreach ($groupName in @('topLevelPackages', 'transitivePackages')) {
                $group = $framework.PSObject.Properties[$groupName]
                if ($null -eq $group) { continue }
                foreach ($package in @($group.Value)) {
                    $vulnerabilities = $package.PSObject.Properties['vulnerabilities']
                    if ($null -ne $vulnerabilities -and
                        @($vulnerabilities.Value).Count -gt 0) {
                        $found.Add("$($project.path): $($package.id) $($package.resolvedVersion)")
                    }
                }
            }
        }
    }
    if ($found.Count -ne 0) {
        throw "NuGet vulnerability gate failed:`n - $($found -join "`n - ")"
    }
}

function Invoke-DuskFlowFenceSignAndVerify {
    param([Parameter(Mandatory = $true)] [string] $Path)

    & $script:signing.SignToolPath sign /fd SHA256 `
        /sha1 $script:signing.CertificateThumbprint `
        /tr $script:signing.TimestampUrl /td SHA256 `
        /d DuskFlowFence $Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign failed for $Path with exit code $LASTEXITCODE."
    }
    & $script:signing.SignToolPath verify /pa /all /tw $Path
    if ($LASTEXITCODE -ne 0) {
        throw "signtool verify /pa /all /tw failed for $Path with exit code $LASTEXITCODE."
    }
    [void](Assert-DuskFlowFenceAuthenticodeSignature `
        -Path $Path `
        -ExpectedThumbprint $script:signing.CertificateThumbprint `
        -RequireTimestamp)
}

function Remove-DuskFlowFenceCandidateWorkDirectory {
    param([Parameter(Mandatory = $true)] [string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $allowed = [IO.Path]::GetFullPath((Join-Path $script:artifactsRoot '.release-candidate-work'))
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $fullPath -AllowedRoot $allowed)
    Remove-Item -LiteralPath $fullPath -Recurse -Force
}

if (-not $IsWindows -or
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne
        [Runtime.InteropServices.Architecture]::X64) {
    throw 'Formal DuskFlowFence candidates must be built on native Windows x64.'
}
Assert-DuskFlowFenceStableVersion -Version $Version
Assert-DuskFlowFenceRepositoryPart $RepositoryOwner 'RepositoryOwner'
Assert-DuskFlowFenceRepositoryPart $RepositoryName 'RepositoryName'

$dotNetPath = Resolve-DuskFlowFenceDotNet
$sdkVersion = Assert-DuskFlowFenceDotNetSdk -DotNetPath $dotNetPath
$source = Assert-DuskFlowFenceFormalSource `
    -RepositoryRoot $repositoryRoot `
    -Version $Version `
    -RepositoryOwner $RepositoryOwner `
    -RepositoryName $RepositoryName
$signing = Assert-DuskFlowFenceSigningConfiguration `
    -SignToolPath $SignToolPath `
    -SignCertificateThumbprint $SignCertificateThumbprint `
    -SignTimestampUrl $SignTimestampUrl
$certificate = Get-DuskFlowFenceSigningCertificate `
    -Thumbprint $signing.CertificateThumbprint

if (-not (Test-Path -LiteralPath $artifactsRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $artifactsRoot | Out-Null
}
[void](Assert-DuskFlowFencePathWithinRoot `
    -Path $artifactsRoot -AllowedRoot $artifactsRoot)
$candidateParent = Join-Path $artifactsRoot 'release-candidates'
if (-not (Test-Path -LiteralPath $candidateParent -PathType Container)) {
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $candidateParent -AllowedRoot $artifactsRoot -AllowMissing)
    New-Item -ItemType Directory -Path $candidateParent | Out-Null
}
[void](Assert-DuskFlowFencePathWithinRoot `
    -Path $candidateParent -AllowedRoot $artifactsRoot)
$candidateDirectory = Join-Path $candidateParent $Version
if (Test-Path -LiteralPath $candidateDirectory) {
    throw "Refusing to replace an existing release candidate: $candidateDirectory"
}

$workParent = Join-Path $artifactsRoot '.release-candidate-work'
if (-not (Test-Path -LiteralPath $workParent -PathType Container)) {
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $workParent -AllowedRoot $artifactsRoot -AllowMissing)
    New-Item -ItemType Directory -Path $workParent | Out-Null
}
$workRoot = Join-Path $workParent ([Guid]::NewGuid().ToString('N'))
[void](Assert-DuskFlowFencePathWithinRoot `
    -Path $workRoot -AllowedRoot $workParent -AllowMissing)
New-Item -ItemType Directory -Path $workRoot | Out-Null
$sourceArchive = Join-Path $workRoot 'source.tar'
$sourceRoot = Join-Path $workRoot 'source'
$prepared = Join-Path $workRoot 'candidate'
$payloadRoot = Join-Path $prepared 'payload'
$testResultsRoot = Join-Path $prepared 'test-results'
$leakToolRoot = Join-Path $prepared 'tools\leak-testing'
$signedUninstallerWork = Join-Path $workRoot 'signed-uninstaller'
foreach ($directory in @(
        $sourceRoot,
        $prepared,
        $payloadRoot,
        $testResultsRoot,
        $leakToolRoot,
        $signedUninstallerWork)) {
    New-Item -ItemType Directory -Path $directory | Out-Null
}

try {
    & git -C $repositoryRoot archive --format=tar `
        "--output=$sourceArchive" $source.SourceCommit
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not archive the exact tagged source commit.'
    }
    & tar.exe -xf $sourceArchive -C $sourceRoot
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not extract the exact tagged source archive.'
    }
    foreach ($entry in Get-ChildItem -LiteralPath $sourceRoot -Recurse -Force) {
        if ($entry.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            -not [string]::IsNullOrWhiteSpace([string]$entry.LinkType)) {
            throw "Archived source contains a link or reparse point: $($entry.FullName)"
        }
    }

    & (Join-Path $sourceRoot 'scripts\Test-ReleaseInfrastructure.ps1') | Out-Host
    $nugetConfigPath = Join-Path $sourceRoot 'NuGet.Config'
    if (-not (Test-Path -LiteralPath $nugetConfigPath -PathType Leaf)) {
        throw 'The tagged source archive does not contain the controlled NuGet.Config.'
    }
    $nugetPackagesRoot = Join-Path $workRoot 'nuget-packages'
    New-Item -ItemType Directory -Path $nugetPackagesRoot | Out-Null
    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'restore', 'DuskFlowFence.sln', '--runtime', 'win-x64',
        '--configfile', $nugetConfigPath, '--packages', $nugetPackagesRoot,
        "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion")
    Assert-DuskFlowFenceNoVulnerablePackages -WorkingDirectory $sourceRoot
    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'format', 'DuskFlowFence.sln', '--verify-no-changes', '--no-restore')
    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'build', 'DuskFlowFence.sln', '--configuration', 'Release', '--no-restore',
        '-p:ContinuousIntegrationBuild=true', "-p:Version=$Version",
        "-p:SourceRevisionId=$($source.SourceCommit)")
    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'test', 'tests\DuskFlowFence.Tests.Unit\DuskFlowFence.Tests.Unit.csproj',
        '--configuration', 'Release', '--no-build', "-p:Version=$Version",
        '--logger', 'trx;LogFileName=unit.trx',
        '--results-directory', $testResultsRoot)
    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'test', 'tests\DuskFlowFence.Tests.Integration\DuskFlowFence.Tests.Integration.csproj',
        '--configuration', 'Release', '--no-build', "-p:Version=$Version",
        '--logger', 'trx;LogFileName=integration.trx',
        '--results-directory', $testResultsRoot)
    Assert-DuskFlowFenceTrxComplete `
        -Path (Join-Path $testResultsRoot 'unit.trx') -SuiteName 'Unit tests'
    Assert-DuskFlowFenceTrxComplete `
        -Path (Join-Path $testResultsRoot 'integration.trx') -SuiteName 'Integration tests'

    $projects = [ordered]@{
        App = 'src\DuskFlowFence.App\DuskFlowFence.App.csproj'
        Service = 'src\DuskFlowFence.Service\DuskFlowFence.Service.csproj'
        CoreShim = 'src\DuskFlowFence.CoreShim\DuskFlowFence.CoreShim.csproj'
        DnsBroker = 'src\DuskFlowFence.DnsBroker\DuskFlowFence.DnsBroker.csproj'
        DirectRelay = 'src\DuskFlowFence.DirectRelay\DuskFlowFence.DirectRelay.csproj'
        Maintenance = 'src\DuskFlowFence.Maintenance\DuskFlowFence.Maintenance.csproj'
    }
    foreach ($entry in $projects.GetEnumerator()) {
        $output = Join-Path $payloadRoot $entry.Key
        New-Item -ItemType Directory -Path $output | Out-Null
        Invoke-DuskFlowFenceDotNet $sourceRoot @(
            'publish', $entry.Value, '--configuration', 'Release',
            '--runtime', 'win-x64', '--self-contained', 'true',
            '--output', $output,
            "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion",
            '-p:PublishTrimmed=false', '-p:PublishReadyToRun=false',
            '-p:DebugType=None', '-p:DebugSymbols=false',
            '-p:ContinuousIntegrationBuild=true', "-p:Version=$Version",
            "-p:SourceRevisionId=$($source.SourceCommit)",
            '-p:DuskFlowFenceReleaseBuild=true',
            "-p:DuskFlowFenceRepositoryOwner=$RepositoryOwner",
            "-p:DuskFlowFenceRepositoryName=$RepositoryName",
            "-p:DuskFlowFenceWindowsX64AssetName=$assetName",
            "-p:DuskFlowFenceUpdateSignerSpkiSha256=$($certificate.SpkiSha256)")
    }

    Invoke-DuskFlowFenceDotNet $sourceRoot @(
        'publish',
        'tests\DuskFlowFence.Tests.Leak\DuskFlowFence.Tests.Leak.csproj',
        '--configuration', 'Release', '--runtime', 'win-x64',
        '--self-contained', 'true', '--output', $leakToolRoot,
        "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion",
        '-p:PublishTrimmed=false', '-p:PublishReadyToRun=false',
        '-p:DebugType=None', '-p:DebugSymbols=false',
        '-p:ContinuousIntegrationBuild=true', "-p:Version=$Version",
        "-p:SourceRevisionId=$($source.SourceCommit)")

    $runtimeAudit = Get-DuskFlowFenceRuntimePackAudit `
        -Root $payloadRoot `
        -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion `
        -RequireWindowsDesktop
    $leakRuntimeAudit = Get-DuskFlowFenceRuntimePackAudit `
        -Root $leakToolRoot `
        -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion
    $payloadRuntimeNotice = Copy-DuskFlowFenceRuntimeNotice `
        -RepositoryRoot $sourceRoot `
        -DestinationRoot $payloadRoot `
        -RuntimeVersion $DuskFlowFenceApprovedRuntimePackVersion

    $signableFiles = Get-ChildItem -LiteralPath $payloadRoot, $leakToolRoot -Recurse -File |
        Where-Object { $_.Name -like 'DuskFlowFence*.exe' -or $_.Name -like 'DuskFlowFence*.dll' } |
        Sort-Object FullName
    if (@($signableFiles).Count -eq 0) {
        throw 'Formal release candidate did not produce any DuskFlowFence files to sign.'
    }
    foreach ($file in $signableFiles) {
        Invoke-DuskFlowFenceSignAndVerify -Path $file.FullName
    }

    & (Join-Path $sourceRoot 'scripts\Test-ReleaseInfrastructure.ps1') `
        -PayloadRoot $payloadRoot | Out-Host
    $payloadInventory = @(Get-DuskFlowFencePayloadInventory -PayloadRoot $payloadRoot)
    $payloadDigest = Get-DuskFlowFencePayloadInventoryDigest -Inventory $payloadInventory
    $leakToolInventory = @(Get-DuskFlowFencePayloadInventory -PayloadRoot $leakToolRoot)
    $leakToolDigest = Get-DuskFlowFencePayloadInventoryDigest -Inventory $leakToolInventory

    $innoCompiler = & (Join-Path $sourceRoot 'scripts\Get-InnoSetup.ps1') `
        -ArtifactsRoot $artifactsRoot
    $innoSignCommand = '$q' + $signing.SignToolPath +
        '$q sign /fd SHA256 /sha1 ' + $signing.CertificateThumbprint +
        ' /tr $q' + $signing.TimestampUrl +
        '$q /td SHA256 /d $qDuskFlowFence$q $f'
    $innoArguments = @(
        '/Qp',
        "/DAppVersion=$Version",
        "/DPayloadRoot=$payloadRoot",
        "/DRepositoryRoot=$sourceRoot",
        "/DInstallerOutput=$prepared",
        '/DSignedRelease=1',
        "/DSignedUninstallerDir=$signedUninstallerWork",
        "/SDuskFlowFenceAuthenticode=$innoSignCommand",
        (Join-Path $sourceRoot 'installer\DuskFlowFence.iss')
    )
    & $innoCompiler @innoArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed with exit code $LASTEXITCODE."
    }
    $installerPath = Join-Path $prepared $assetName
    & $signing.SignToolPath verify /pa /all /tw $installerPath
    if ($LASTEXITCODE -ne 0) {
        throw 'The Inno-built installer failed signtool verify /pa /all /tw.'
    }
    [void](Assert-DuskFlowFenceAuthenticodeSignature `
        -Path $installerPath `
        -ExpectedThumbprint $signing.CertificateThumbprint `
        -RequireTimestamp)

    $signedUninstallerCandidates = @(Get-ChildItem `
        -LiteralPath $signedUninstallerWork -File | Where-Object {
            $signature = Get-AuthenticodeSignature -LiteralPath $_.FullName
            $signature.Status -eq [Management.Automation.SignatureStatus]::Valid -and
            $null -ne $signature.SignerCertificate -and
            [string]::Equals(
                $signature.SignerCertificate.Thumbprint,
                $signing.CertificateThumbprint,
                [StringComparison]::OrdinalIgnoreCase) -and
            $null -ne $signature.TimeStamperCertificate
        })
    if ($signedUninstallerCandidates.Count -ne 1) {
        throw 'Inno Setup must produce exactly one timestamped, signed uninstaller template.'
    }
    $signedUninstallerHash = (Get-FileHash `
        -LiteralPath $signedUninstallerCandidates[0].FullName -Algorithm SHA256).Hash
    $signingEvidenceDirectory = Join-Path $prepared 'signing-evidence'
    New-Item -ItemType Directory -Path $signingEvidenceDirectory | Out-Null
    $signedUninstallerName = "signed-uninstaller-$($signedUninstallerHash.Substring(0, 16)).exe"
    $signedUninstallerEvidence = Join-Path $signingEvidenceDirectory $signedUninstallerName
    Copy-Item -LiteralPath $signedUninstallerCandidates[0].FullName `
        -Destination $signedUninstallerEvidence

    Copy-Item -LiteralPath @(
        (Join-Path $sourceRoot 'LICENSE'),
        (Join-Path $sourceRoot 'README.md'),
        (Join-Path $sourceRoot 'SECURITY.md'),
        (Join-Path $sourceRoot 'THIRD-PARTY-NOTICES.md'),
        (Join-Path $sourceRoot 'THIRD-PARTY-LICENSE-DOTNET-MIT.txt'),
        (Join-Path $sourceRoot 'THIRD-PARTY-LICENSE-INNO-SETUP.txt')) `
        -Destination $prepared
    Copy-DuskFlowFenceReleaseDocuments `
        -RepositoryRoot $sourceRoot -DestinationRoot $prepared
    $releaseRuntimeNotice = Copy-DuskFlowFenceRuntimeNotice `
        -RepositoryRoot $sourceRoot `
        -DestinationRoot $prepared `
        -RuntimeVersion $DuskFlowFenceApprovedRuntimePackVersion
    @'
DO NOT PUBLISH THIS DIRECTORY.

This is a signed but non-publishable release candidate. Run the complete physical
acceptance matrix with the bundled, non-installed leak-testing tool. Only
Promote-Release.ps1 can create a publishable formal release after validating the
complete schema-v2 evidence set against this exact candidate.
'@ | Set-Content -LiteralPath (Join-Path $prepared 'DO-NOT-PUBLISH.txt') -Encoding utf8NoBOM
    @"
SIGNED RELEASE CANDIDATE (NOT PUBLISHABLE)
Certificate SHA-1 thumbprint: $($signing.CertificateThumbprint)
Signer SPKI SHA-256: $($certificate.SpkiSha256)
Every DuskFlowFence payload/tool binary, the Inno setup, and the embedded signed
uninstaller template were timestamped and verified before candidate freezing.
"@ | Set-Content -LiteralPath (Join-Path $prepared 'SIGNING-STATUS.txt') -Encoding utf8NoBOM

    $sourceArchiveName = "DuskFlowFence-$Version-source.zip"
    $frozenSourceArchive = Join-Path $prepared $sourceArchiveName
    & git -C $repositoryRoot archive --format=zip `
        "--output=$frozenSourceArchive" `
        "--prefix=DuskFlowFence-$Version/" `
        $source.SourceCommit
    if ($LASTEXITCODE -ne 0 -or
        -not (Test-Path -LiteralPath $frozenSourceArchive -PathType Leaf)) {
        throw 'Could not create the exact tagged corresponding-source archive.'
    }

    $installerItem = Get-Item -LiteralPath $installerPath
    $uninstallerItem = Get-Item -LiteralPath $signedUninstallerEvidence
    $sourceArchiveItem = Get-Item -LiteralPath $frozenSourceArchive
    # Freeze every candidate file that already exists.  The manifest and
    # SHA256SUMS are written afterwards to avoid a circular digest; physical
    # evidence later anchors the manifest itself.
    $candidateInventory = @(
        Get-DuskFlowFencePayloadInventory -PayloadRoot $prepared)
    $candidateInventoryDigest = Get-DuskFlowFencePayloadInventoryDigest `
        -Inventory $candidateInventory
    $manifest = [ordered]@{
        schemaVersion = 2
        product = 'DuskFlowFence'
        version = $Version
        license = 'AGPL-3.0-only'
        buildKind = 'release-candidate'
        publishable = $false
        updateFeedEnabled = $true
        runtimeIdentifier = 'win-x64'
        selfContained = $true
        portable = $false
        arm64 = $false
        repositoryOwner = $RepositoryOwner
        repositoryName = $RepositoryName
        windowsX64AssetName = $assetName
        sdkVersion = $sdkVersion
        runtimePacks = [ordered]@{
            'Microsoft.NETCore.App' = $runtimeAudit.NetCoreVersion
            'Microsoft.WindowsDesktop.App' = $runtimeAudit.WindowsDesktopVersion
        }
        auditedDepsFiles = $runtimeAudit.DepsFileCount
        dotNetRuntimeThirdPartyNotice = $releaseRuntimeNotice.RelativePath
        dotNetRuntimeThirdPartyNoticeSha256 = $releaseRuntimeNotice.Sha256
        sourceCommit = $source.SourceCommit
        source = [ordered]@{
            commit = $source.SourceCommit
            tag = $source.TagName
            tagObject = $source.TagObject
            originUrl = $source.OriginUrl
            remoteTagObject = $source.RemoteTagObject
            remoteTagCommit = $source.RemoteTagCommit
            dirty = $false
        }
        sourceArchive = [ordered]@{
            path = $sourceArchiveName
            size = $sourceArchiveItem.Length
            sha256 = (Get-FileHash `
                -LiteralPath $frozenSourceArchive -Algorithm SHA256).Hash
        }
        candidateCreatedAt = [DateTimeOffset]::UtcNow.ToString('O')
        candidateInventory = $candidateInventory
        candidateInventorySha256 = $candidateInventoryDigest
        payloadInventory = $payloadInventory
        payloadInventorySha256 = $payloadDigest
        installerPayloadInventorySha256 = $payloadDigest
        evidenceTool = [ordered]@{
            path = 'tools/leak-testing/DuskFlowFence.Tests.Leak.exe'
            selfContained = $true
            installed = $false
            runtimePackVersion = $leakRuntimeAudit.NetCoreVersion
            inventory = $leakToolInventory
            inventorySha256 = $leakToolDigest
        }
        installer = [ordered]@{
            path = $assetName
            size = $installerItem.Length
            sha256 = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash
        }
        signing = [ordered]@{
            status = 'signed-and-verified'
            certificateThumbprint = $signing.CertificateThumbprint
            signerSpkiSha256 = $certificate.SpkiSha256
            timestampUrl = $signing.TimestampUrl
            signedUninstaller = $true
            uninstallerTemplate = [ordered]@{
                path = "signing-evidence/$signedUninstallerName"
                size = $uninstallerItem.Length
                sha256 = (Get-FileHash `
                    -LiteralPath $signedUninstallerEvidence -Algorithm SHA256).Hash
            }
        }
    }
    $manifest | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $prepared 'candidate-manifest.json') `
            -Encoding utf8NoBOM
    Write-DuskFlowFenceSha256Manifest -Directory $prepared

    & (Join-Path $sourceRoot 'scripts\Test-ReleaseInfrastructure.ps1') `
        -CandidateDirectory $prepared | Out-Host

    [void](Assert-DuskFlowFenceCandidateManifest `
        -CandidateDirectory $prepared `
        -Version $Version `
        -RepositoryOwner $RepositoryOwner `
        -RepositoryName $RepositoryName `
        -Source $source `
        -ExpectedSignerThumbprint $signing.CertificateThumbprint)

    $promotedCandidate = Invoke-DuskFlowFenceAtomicDirectoryPromotion `
        -PreparedDirectory $prepared `
        -FinalDirectory $candidateDirectory `
        -AllowedRoot $artifactsRoot `
        -Validate {
            param($directory)
            [void](Assert-DuskFlowFenceCandidateManifest `
                -CandidateDirectory $directory `
                -Version $Version `
                -RepositoryOwner $RepositoryOwner `
                -RepositoryName $RepositoryName `
                -Source $source `
                -ExpectedSignerThumbprint $signing.CertificateThumbprint)
            $true
        }
    Write-Host "Signed, non-publishable release candidate: $promotedCandidate"
    Write-Host "Candidate manifest: $(Join-Path $promotedCandidate 'candidate-manifest.json')"
}
finally {
    Remove-DuskFlowFenceCandidateWorkDirectory -Path $workRoot
}
