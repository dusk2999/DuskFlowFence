[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Version,
    [Parameter(Mandatory = $true)] [string] $RepositoryOwner,
    [Parameter(Mandatory = $true)] [string] $RepositoryName,
    [Parameter(Mandatory = $true)] [string] $SignCertificateThumbprint,
    [Parameter(Mandatory = $true)] [string[]] $EvidenceManifestPath,
    [string] $CandidateDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$assetName = 'DuskFlowFence-Setup-x64.exe'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$artifactsRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot 'artifacts'))
. (Join-Path $PSScriptRoot 'Release-Common.ps1')
. (Join-Path $PSScriptRoot 'Release-Governance.ps1')

function Remove-DuskFlowFencePromotionWorkDirectory {
    param([Parameter(Mandatory = $true)] [string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $allowed = [IO.Path]::GetFullPath((Join-Path $script:artifactsRoot '.release-promotion-work'))
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $fullPath -AllowedRoot $allowed)
    Remove-Item -LiteralPath $fullPath -Recurse -Force
}

function Assert-DuskFlowFencePreparedFormalRelease {
    param(
        [Parameter(Mandatory = $true)] [string] $Directory,
        [Parameter(Mandatory = $true)] [object] $Candidate,
        [Parameter(Mandatory = $true)] [object] $Source,
        [Parameter(Mandatory = $true)] [object[]] $Evidence
    )

    $fullRoot = [IO.Path]::GetFullPath($Directory)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $fullRoot -AllowedRoot $script:artifactsRoot)
    $installerPath = Join-Path $fullRoot $script:assetName
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf) -or
        -not [string]::Equals(
            (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash,
            $Candidate.InstallerSha256,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Prepared formal installer is not byte-for-byte identical to the tested candidate.'
    }
    $signature = Assert-DuskFlowFenceAuthenticodeSignature `
        -Path $installerPath `
        -ExpectedThumbprint $Candidate.SignerThumbprint `
        -RequireTimestamp
    if (-not [string]::Equals(
            (Get-DuskFlowFenceCertificateSpkiSha256 `
                -Certificate $signature.SignerCertificate),
            $Candidate.SignerSpkiSha256,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Prepared formal installer signer SPKI differs from the tested candidate.'
    }

    $candidateManifestCopy = Join-Path $fullRoot 'candidate-manifest.json'
    if (-not [string]::Equals(
            (Get-FileHash -LiteralPath $candidateManifestCopy -Algorithm SHA256).Hash,
            $Candidate.ManifestSha256,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Prepared formal release does not contain the exact candidate manifest.'
    }
    $sourceArchiveCopy = Join-Path $fullRoot ([IO.Path]::GetFileName($Candidate.SourceArchivePath))
    if (-not [string]::Equals(
            (Get-FileHash -LiteralPath $sourceArchiveCopy -Algorithm SHA256).Hash,
            $Candidate.SourceArchiveSha256,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Prepared formal corresponding-source archive differs from the tagged candidate.'
    }
    $manifestPath = Join-Path $fullRoot 'release-manifest.json'
    $manifest = Read-DuskFlowFenceJsonObject `
        -Path $manifestPath -Context 'Formal release manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifest `
        -Names @(
            'schemaVersion',
            'product',
            'version',
            'license',
            'buildKind',
            'publishable',
            'updateFeedEnabled',
            'runtimeIdentifier',
            'selfContained',
            'portable',
            'arm64',
            'repositoryOwner',
            'repositoryName',
            'windowsX64AssetName',
            'sdkVersion',
            'runtimePacks',
            'auditedDepsFiles',
            'dotNetRuntimeThirdPartyNotice',
            'dotNetRuntimeThirdPartyNoticeSha256',
            'sourceCommit',
            'source',
            'promotedAt',
            'candidate',
            'sourceArchive',
            'installer',
            'signing',
            'requiredScenarios',
            'evidence') `
        -Context 'formal manifest'
    if ((Get-DuskFlowFenceRequiredInteger $manifest 'schemaVersion' 'formal manifest') -ne 2 -or
        (Get-DuskFlowFenceRequiredString $manifest 'product' 'formal manifest') -cne 'DuskFlowFence' -or
        (Get-DuskFlowFenceRequiredString $manifest 'version' 'formal manifest') -cne $script:Version -or
        (Get-DuskFlowFenceRequiredString $manifest 'buildKind' 'formal manifest') -cne 'release' -or
        -not (Get-DuskFlowFenceRequiredBoolean $manifest 'publishable' 'formal manifest') -or
        -not (Get-DuskFlowFenceRequiredBoolean $manifest 'updateFeedEnabled' 'formal manifest') -or
        (Get-DuskFlowFenceRequiredString $manifest 'sourceCommit' 'formal manifest') -cne
            $Source.SourceCommit -or
        @(Get-DuskFlowFenceRequiredArray $manifest 'evidence' 'formal manifest').Count -ne
            $Evidence.Count) {
        throw 'Prepared formal release manifest is incomplete or non-publishable.'
    }
    $manifestRuntimePacks = Get-DuskFlowFenceRequiredObject `
        $manifest 'runtimePacks' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestRuntimePacks `
        -Names @('Microsoft.NETCore.App', 'Microsoft.WindowsDesktop.App') `
        -Context 'formal runtime packs'
    $manifestSource = Get-DuskFlowFenceRequiredObject `
        $manifest 'source' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestSource `
        -Names @(
            'commit',
            'tag',
            'tagObject',
            'originUrl',
            'remoteTagObject',
            'remoteTagCommit',
            'dirty') `
        -Context 'formal source'
    $manifestCandidate = Get-DuskFlowFenceRequiredObject `
        $manifest 'candidate' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestCandidate `
        -Names @(
            'manifest',
            'manifestSha256',
            'payloadInventorySha256',
            'installerSha256',
            'sourceArchiveSha256') `
        -Context 'formal candidate'
    $manifestSourceArchive = Get-DuskFlowFenceRequiredObject `
        $manifest 'sourceArchive' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestSourceArchive -Names @('path', 'size', 'sha256') `
        -Context 'formal source archive'
    $manifestInstaller = Get-DuskFlowFenceRequiredObject `
        $manifest 'installer' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestInstaller -Names @('path', 'size', 'sha256') `
        -Context 'formal installer'
    $manifestSigning = Get-DuskFlowFenceRequiredObject `
        $manifest 'signing' 'formal manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $manifestSigning `
        -Names @(
            'status',
            'certificateThumbprint',
            'signerSpkiSha256',
            'signedUninstaller') `
        -Context 'formal signing'
    foreach ($evidenceRecord in @(Get-DuskFlowFenceRequiredArray `
            $manifest 'evidence' 'formal manifest')) {
        Assert-DuskFlowFenceExactPropertySet `
            -Object $evidenceRecord `
            -Names @(
                'scenarioLabel',
                'capturedAt',
                'manifestSha256',
                'coreKind',
                'coreDeclaredVersion',
                'v2rayNDeclaredVersion',
                'windowsBuild',
                'payloadInventorySha256') `
            -Context 'formal evidence record'
    }
    foreach ($required in @(
            'LICENSE',
            'README.md',
            'SECURITY.md',
            'THIRD-PARTY-NOTICES.md',
            'THIRD-PARTY-LICENSE-DOTNET-MIT.txt',
            'THIRD-PARTY-LICENSE-INNO-SETUP.txt',
            'SIGNING-STATUS.txt',
            'candidate-manifest.json',
            'release-manifest.json',
            'SHA256SUMS.txt')) {
        if (-not (Test-Path -LiteralPath (Join-Path $fullRoot $required) -PathType Leaf)) {
            throw "Prepared formal release is missing $required."
        }
    }
    foreach ($relative in @($DuskFlowFenceRuntimeNoticeRelativePath) +
        @($DuskFlowFenceReleaseDocumentRelativePaths)) {
        if (-not (Test-Path -LiteralPath `
                (Join-Path $fullRoot $relative.Replace('/', '\')) -PathType Leaf)) {
            throw "Prepared formal release is missing $relative."
        }
    }

    $expectedHashes = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($line in Get-Content -LiteralPath (Join-Path $fullRoot 'SHA256SUMS.txt')) {
        if ($line -notmatch '^([A-F0-9]{64}) \*(.+)$') {
            throw "Invalid SHA256SUMS record: $line"
        }
        $relative = $Matches[2]
        if ([IO.Path]::IsPathRooted($relative) -or $relative.Contains('\') -or
            $relative.Contains(':') -or $relative.Split('/') -contains '..' -or
            -not $expectedHashes.Add($relative)) {
            throw "Unsafe or duplicate SHA256SUMS path: $relative"
        }
        $path = Join-Path $fullRoot $relative.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $Matches[1]) {
            throw "SHA256SUMS mismatch: $relative"
        }
    }
    foreach ($file in Get-ChildItem -LiteralPath $fullRoot -Recurse -File) {
        $relative = [IO.Path]::GetRelativePath($fullRoot, $file.FullName).Replace('\', '/')
        if ($relative -cne 'SHA256SUMS.txt' -and -not $expectedHashes.Contains($relative)) {
            throw "Formal release file is not covered by SHA256SUMS: $relative"
        }
    }
    return $true
}

if (-not $IsWindows -or
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne
        [Runtime.InteropServices.Architecture]::X64) {
    throw 'Formal DuskFlowFence promotion must run on native Windows x64.'
}
Assert-DuskFlowFenceStableVersion -Version $Version
Assert-DuskFlowFenceRepositoryPart $RepositoryOwner 'RepositoryOwner'
Assert-DuskFlowFenceRepositoryPart $RepositoryName 'RepositoryName'
if ($SignCertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
    throw 'SignCertificateThumbprint must be the expected 40-hex formal signer identity.'
}
[void](Assert-DuskFlowFenceDotNetSdk -DotNetPath (Resolve-DuskFlowFenceDotNet))
$source = Assert-DuskFlowFenceFormalSource `
    -RepositoryRoot $repositoryRoot `
    -Version $Version `
    -RepositoryOwner $RepositoryOwner `
    -RepositoryName $RepositoryName

$candidateParent = Join-Path $artifactsRoot 'release-candidates'
$candidateRoot = [string]::IsNullOrWhiteSpace($CandidateDirectory) `
    ? (Join-Path $candidateParent $Version) `
    : [IO.Path]::GetFullPath($CandidateDirectory)
[void](Assert-DuskFlowFencePathWithinRoot `
    -Path $candidateRoot -AllowedRoot $candidateParent)
$candidate = Assert-DuskFlowFenceCandidateManifest `
    -CandidateDirectory $candidateRoot `
    -Version $Version `
    -RepositoryOwner $RepositoryOwner `
    -RepositoryName $RepositoryName `
    -Source $source `
    -ExpectedSignerThumbprint $SignCertificateThumbprint

$evidence = @(Assert-DuskFlowFenceEvidenceSet `
    -EvidenceManifestPath $EvidenceManifestPath `
    -CandidateManifestPath $candidate.ManifestPath `
    -PayloadRoot $candidate.PayloadRoot `
    -Version $Version `
    -SourceCommit $source.SourceCommit)

# The remote tag and clean-source gate are checked again after potentially long
# physical-evidence validation, immediately before preparing formal output.
$sourceAfterEvidence = Assert-DuskFlowFenceFormalSource `
    -RepositoryRoot $repositoryRoot `
    -Version $Version `
    -RepositoryOwner $RepositoryOwner `
    -RepositoryName $RepositoryName
if ($sourceAfterEvidence.SourceCommit -cne $source.SourceCommit -or
    $sourceAfterEvidence.RemoteTagObject -cne $source.RemoteTagObject) {
    throw 'Formal source changed while evidence was being validated.'
}

$releaseParent = Join-Path $artifactsRoot 'release'
if (-not (Test-Path -LiteralPath $releaseParent -PathType Container)) {
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $releaseParent -AllowedRoot $artifactsRoot -AllowMissing)
    New-Item -ItemType Directory -Path $releaseParent | Out-Null
}
$finalDirectory = Join-Path $releaseParent $Version
if (Test-Path -LiteralPath $finalDirectory) {
    throw "Refusing to replace an existing formal release: $finalDirectory"
}
$workParent = Join-Path $artifactsRoot '.release-promotion-work'
if (-not (Test-Path -LiteralPath $workParent -PathType Container)) {
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $workParent -AllowedRoot $artifactsRoot -AllowMissing)
    New-Item -ItemType Directory -Path $workParent | Out-Null
}
$workRoot = Join-Path $workParent ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workRoot | Out-Null
$prepared = Join-Path $workRoot 'formal-release'
New-Item -ItemType Directory -Path $prepared | Out-Null

try {
    Copy-Item -LiteralPath $candidate.InstallerPath -Destination $prepared
    foreach ($name in @(
            'LICENSE',
            'README.md',
            'SECURITY.md',
            'THIRD-PARTY-NOTICES.md',
            'THIRD-PARTY-LICENSE-DOTNET-MIT.txt',
            'THIRD-PARTY-LICENSE-INNO-SETUP.txt')) {
        Copy-Item -LiteralPath (Join-Path $candidateRoot $name) -Destination $prepared
    }
    Copy-DuskFlowFenceReleaseDocuments `
        -RepositoryRoot $candidateRoot -DestinationRoot $prepared
    $runtimeNoticeSource = Join-Path $candidateRoot `
        $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\')
    $runtimeNoticeDestination = Join-Path $prepared `
        $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\')
    New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($runtimeNoticeDestination)) `
        -Force | Out-Null
    Copy-Item -LiteralPath $runtimeNoticeSource -Destination $runtimeNoticeDestination
    Copy-Item -LiteralPath $candidate.ManifestPath `
        -Destination (Join-Path $prepared 'candidate-manifest.json')
    Copy-Item -LiteralPath $candidate.SourceArchivePath -Destination $prepared

    @"
SIGNED FORMAL RELEASE
Certificate SHA-1 thumbprint: $($candidate.SignerThumbprint)
Signer SPKI SHA-256: $($candidate.SignerSpkiSha256)
The installer is byte-for-byte identical to the signed candidate covered by the
complete physical schema-v2 evidence matrix. Promotion did not rebuild or resign it.
The embedded Inno uninstaller and DuskFlowFence payload files were signed and
timestamped during candidate construction.
"@ | Set-Content -LiteralPath (Join-Path $prepared 'SIGNING-STATUS.txt') -Encoding utf8NoBOM

    $releaseManifest = [ordered]@{
        schemaVersion = 2
        product = 'DuskFlowFence'
        version = $Version
        license = 'AGPL-3.0-only'
        buildKind = 'release'
        publishable = $true
        updateFeedEnabled = $true
        runtimeIdentifier = 'win-x64'
        selfContained = $true
        portable = $false
        arm64 = $false
        repositoryOwner = $RepositoryOwner
        repositoryName = $RepositoryName
        windowsX64AssetName = $assetName
        sdkVersion = $DuskFlowFenceRequiredSdkVersion
        runtimePacks = [ordered]@{
            'Microsoft.NETCore.App' = $DuskFlowFenceApprovedRuntimePackVersion
            'Microsoft.WindowsDesktop.App' = $DuskFlowFenceApprovedRuntimePackVersion
        }
        auditedDepsFiles = $candidate.Manifest.auditedDepsFiles
        dotNetRuntimeThirdPartyNotice = $DuskFlowFenceRuntimeNoticeRelativePath
        dotNetRuntimeThirdPartyNoticeSha256 =
            (Get-FileHash -LiteralPath $runtimeNoticeDestination -Algorithm SHA256).Hash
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
        promotedAt = [DateTimeOffset]::UtcNow.ToString('O')
        candidate = [ordered]@{
            manifest = 'candidate-manifest.json'
            manifestSha256 = $candidate.ManifestSha256
            payloadInventorySha256 = $candidate.PayloadInventorySha256
            installerSha256 = $candidate.InstallerSha256
            sourceArchiveSha256 = $candidate.SourceArchiveSha256
        }
        sourceArchive = [ordered]@{
            path = [IO.Path]::GetFileName($candidate.SourceArchivePath)
            size = (Get-Item -LiteralPath $candidate.SourceArchivePath).Length
            sha256 = $candidate.SourceArchiveSha256
        }
        installer = [ordered]@{
            path = $assetName
            size = (Get-Item -LiteralPath $candidate.InstallerPath).Length
            sha256 = $candidate.InstallerSha256
        }
        signing = [ordered]@{
            status = 'signed-and-verified'
            certificateThumbprint = $candidate.SignerThumbprint
            signerSpkiSha256 = $candidate.SignerSpkiSha256
            signedUninstaller = $true
        }
        requiredScenarios = @($DuskFlowFenceRequiredReleaseScenarios.Keys)
        evidence = @($evidence | Sort-Object ScenarioLabel | ForEach-Object {
                [ordered]@{
                    scenarioLabel = $_.ScenarioLabel
                    capturedAt = $_.CapturedAt.ToString('O')
                    manifestSha256 = $_.Sha256
                    coreKind = $_.CoreKind
                    coreDeclaredVersion = $_.CoreVersion
                    v2rayNDeclaredVersion = $_.V2rayNVersion
                    windowsBuild = $_.WindowsBuild
                    payloadInventorySha256 = $_.PayloadInventorySha256
                }
            })
    }
    $releaseManifest | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $prepared 'release-manifest.json') `
            -Encoding utf8NoBOM
    Write-DuskFlowFenceSha256Manifest -Directory $prepared

    # Recompute the frozen candidate after all output preparation. A changed
    # candidate or evidence file aborts before a formal directory exists.
    $candidateFinal = Assert-DuskFlowFenceCandidateManifest `
        -CandidateDirectory $candidateRoot `
        -Version $Version `
        -RepositoryOwner $RepositoryOwner `
        -RepositoryName $RepositoryName `
        -Source $source `
        -ExpectedSignerThumbprint $SignCertificateThumbprint
    if ($candidateFinal.ManifestSha256 -cne $candidate.ManifestSha256 -or
        $candidateFinal.PayloadInventorySha256 -cne $candidate.PayloadInventorySha256 -or
        $candidateFinal.InstallerSha256 -cne $candidate.InstallerSha256 -or
        $candidateFinal.SourceArchiveSha256 -cne $candidate.SourceArchiveSha256) {
        throw 'Release candidate changed during formal preparation.'
    }
    foreach ($record in $evidence) {
        if ((Get-FileHash -LiteralPath $record.Path -Algorithm SHA256).Hash -cne
            $record.Sha256) {
            throw "Evidence manifest changed during promotion: $($record.Path)"
        }
    }

    $formalDirectory = Invoke-DuskFlowFenceAtomicDirectoryPromotion `
        -PreparedDirectory $prepared `
        -FinalDirectory $finalDirectory `
        -AllowedRoot $artifactsRoot `
        -Validate {
            param($directory)
            & (Join-Path $repositoryRoot 'scripts\Test-ReleaseInfrastructure.ps1') `
                -ReleaseDirectory $directory | Out-Host
            Assert-DuskFlowFencePreparedFormalRelease `
                -Directory $directory `
                -Candidate $candidate `
                -Source $source `
                -Evidence $evidence
        }
    Write-Host "Formal release promoted atomically: $formalDirectory"
}
finally {
    Remove-DuskFlowFencePromotionWorkDirectory -Path $workRoot
}
