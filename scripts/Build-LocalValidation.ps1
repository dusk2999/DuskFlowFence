[CmdletBinding()]
param(
    [string] $Version = '0.0.0'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$assetName = 'DuskFlowFence-Setup-x64-local-validation.exe'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$artifactsRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot 'artifacts'))
. (Join-Path $PSScriptRoot 'Release-Common.ps1')

function Assert-NoReparsePointBelowRepositoryRoot {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $root = [IO.Path]::GetFullPath($repositoryRoot).TrimEnd('\')
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not [string]::Equals(
            $fullPath,
            $root,
            [StringComparison]::OrdinalIgnoreCase) -and
        -not $fullPath.StartsWith(
            $root + '\',
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to inspect a path outside the repository: $fullPath"
    }

    $current = $root
    $relative = [IO.Path]::GetRelativePath($root, $fullPath)
    $segments = $relative -eq '.' ? @() : $relative.Split('\')
    foreach ($candidate in @($root) + @($segments | ForEach-Object {
                $current = Join-Path $current $_
                $current
            })) {
        try {
            $item = Get-Item -LiteralPath $candidate -Force -ErrorAction Stop
        }
        catch [Management.Automation.ItemNotFoundException] {
            continue
        }
        catch {
            throw "Could not safely inspect validation path ${candidate}: $($_.Exception.Message)"
        }

        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to use a validation path below a reparse point: $candidate"
        }
    }
}

function Reset-IsolatedDirectory {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $fullPath = [IO.Path]::GetFullPath($Path)
    $allowedPrefix = [IO.Path]::GetFullPath(
        (Join-Path $artifactsRoot 'local-validation')).TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $allowedPrefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to reset a path outside artifacts/local-validation: $fullPath"
    }
    Assert-NoReparsePointBelowRepositoryRoot -Path $fullPath

    if (Test-Path -LiteralPath $fullPath) {
        $item = Get-Item -LiteralPath $fullPath -Force
        if (-not $item.PSIsContainer) {
            throw "Refusing to reset a non-directory validation path: $fullPath"
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to reset a reparse-point validation path: $fullPath"
        }
        $resolvedPath = (Resolve-Path -LiteralPath $fullPath).Path
        if (-not [string]::Equals(
                $resolvedPath,
                $fullPath,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to reset a redirected validation path: $resolvedPath"
        }

        Assert-NoReparsePointBelowRepositoryRoot -Path $fullPath
        Remove-Item -LiteralPath $fullPath -Recurse -Force
    }

    Assert-NoReparsePointBelowRepositoryRoot -Path $fullPath
    New-Item -ItemType Directory -Path $fullPath | Out-Null
    Assert-NoReparsePointBelowRepositoryRoot -Path $fullPath
}

function Invoke-DotNet {
    param([Parameter(Mandatory = $true)] [string[]] $Arguments)

    & $dotNetPath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet $($Arguments[0]) failed with exit code $LASTEXITCODE."
    }
}

if (-not $IsWindows) {
    throw 'DuskFlowFence local validation installers must be built on Windows.'
}

if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne
    [Runtime.InteropServices.Architecture]::X64) {
    throw 'DuskFlowFence local validation installers require a native x64 host; ARM64 is not supported.'
}

$dotNetPath = Resolve-DuskFlowFenceDotNet
$sdkVersion = Assert-DuskFlowFenceDotNetSdk -DotNetPath $dotNetPath

$parsedVersion = $null
if (-not [Version]::TryParse($Version, [ref] $parsedVersion) -or
    $Version -notmatch '^\d+\.\d+\.\d+$' -or
    $parsedVersion.Major -gt 255 -or
    $parsedVersion.Minor -gt 255 -or
    $parsedVersion.Build -gt 65535) {
    throw 'Version must be a three-part numeric version, for example 0.0.0.'
}

$sourceCommit = (& git -C $repositoryRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[A-Fa-f0-9]{40}$') {
    throw 'Could not determine the source commit.'
}
$gitStatus = @(& git -C $repositoryRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0) {
    throw 'Could not inspect the source worktree.'
}
$sourceTreeDirty = $gitStatus.Count -gt 0

$validationRoot = Join-Path $artifactsRoot "local-validation\$Version"
$payloadRoot = Join-Path $validationRoot 'payload'
$outputDirectory = Join-Path $validationRoot 'output'
Reset-IsolatedDirectory -Path $validationRoot
New-Item -ItemType Directory -Path $payloadRoot, $outputDirectory | Out-Null

Write-Warning (
    'Building a non-publishable, unsigned local validation installer. ' +
    'The GitHub update feed is deliberately disabled and dirty worktrees are allowed.')

& (Join-Path $PSScriptRoot 'Test-ReleaseInfrastructure.ps1')

Push-Location $repositoryRoot
try {
    Invoke-DotNet -Arguments @(
        'restore',
        'DuskFlowFence.sln',
        '--runtime',
        'win-x64',
        "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion")
    Invoke-DotNet -Arguments @(
        'build',
        'DuskFlowFence.sln',
        '--configuration',
        'Release',
        '--no-restore',
        '-p:ContinuousIntegrationBuild=true',
        "-p:Version=$Version")
    Invoke-DotNet -Arguments @(
        'test',
        'DuskFlowFence.sln',
        '--configuration',
        'Release',
        '--no-build',
        "-p:Version=$Version")

    $publishProjects = [ordered]@{
        App = 'src\DuskFlowFence.App\DuskFlowFence.App.csproj'
        Service = 'src\DuskFlowFence.Service\DuskFlowFence.Service.csproj'
        CoreShim = 'src\DuskFlowFence.CoreShim\DuskFlowFence.CoreShim.csproj'
        DnsBroker = 'src\DuskFlowFence.DnsBroker\DuskFlowFence.DnsBroker.csproj'
        DirectRelay = 'src\DuskFlowFence.DirectRelay\DuskFlowFence.DirectRelay.csproj'
        Maintenance = 'src\DuskFlowFence.Maintenance\DuskFlowFence.Maintenance.csproj'
    }

    foreach ($entry in $publishProjects.GetEnumerator()) {
        $output = Join-Path $payloadRoot $entry.Key
        New-Item -ItemType Directory -Path $output | Out-Null
        Invoke-DotNet -Arguments @(
            'publish',
            $entry.Value,
            '--configuration',
            'Release',
            '--runtime',
            'win-x64',
            '--self-contained',
            'true',
            '--output',
            $output,
            "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion",
            '-p:PublishTrimmed=false',
            '-p:PublishReadyToRun=false',
            '-p:DebugType=None',
            '-p:DebugSymbols=false',
            '-p:ContinuousIntegrationBuild=true',
            '-p:DuskFlowFenceMaintenancePayloadBuild=true',
            "-p:Version=$Version")
    }

    $runtimeAudit = Get-DuskFlowFenceRuntimePackAudit `
        -Root $payloadRoot `
        -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion `
        -RequireWindowsDesktop
    $payloadRuntimeNotice = Copy-DuskFlowFenceRuntimeNotice `
        -RepositoryRoot $repositoryRoot `
        -DestinationRoot $payloadRoot `
        -RuntimeVersion $DuskFlowFenceApprovedRuntimePackVersion

    $leakToolRoot = Join-Path $outputDirectory 'tools\leak-testing'
    New-Item -ItemType Directory -Force -Path $leakToolRoot | Out-Null
    Invoke-DotNet -Arguments @(
        'publish',
        'tests\DuskFlowFence.Tests.Leak\DuskFlowFence.Tests.Leak.csproj',
        '--configuration',
        'Release',
        '--runtime',
        'win-x64',
        '--self-contained',
        'true',
        '--output',
        $leakToolRoot,
        "-p:RuntimeFrameworkVersion=$DuskFlowFenceApprovedRuntimePackVersion",
        '-p:PublishTrimmed=false',
        '-p:PublishReadyToRun=false',
        '-p:DebugType=None',
        '-p:DebugSymbols=false',
        '-p:ContinuousIntegrationBuild=true',
        "-p:Version=$Version")
    $leakToolRuntimeAudit = Get-DuskFlowFenceRuntimePackAudit `
        -Root $leakToolRoot `
        -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion

    $appObjDirectory = Join-Path $repositoryRoot 'src\DuskFlowFence.App\obj\Release'
    $generatedAssemblyInfo = Get-ChildItem -LiteralPath $appObjDirectory -Filter 'DuskFlowFence.App.AssemblyInfo.cs' -Recurse -File |
        Where-Object { $_.FullName -match '[\\/]win-x64[\\/]' }
    if ($null -eq $generatedAssemblyInfo) {
        throw 'Could not inspect generated App assembly metadata.'
    }
    foreach ($assemblyInfo in $generatedAssemblyInfo) {
        $assemblyInfoText = Get-Content -LiteralPath $assemblyInfo.FullName -Raw
        if ($assemblyInfoText -match
            'DuskFlowFence\.(RepositoryOwner|RepositoryName|WindowsX64AssetName)') {
            throw "Local validation App unexpectedly contains release-feed metadata: $($assemblyInfo.FullName)"
        }
    }

    & (Join-Path $PSScriptRoot 'Test-ReleaseInfrastructure.ps1') -PayloadRoot $payloadRoot

    $innoCompiler = & (Join-Path $PSScriptRoot 'Get-InnoSetup.ps1') -ArtifactsRoot $artifactsRoot
    $innoArguments = @(
        '/Qp',
        "/DAppVersion=$Version",
        "/DPayloadRoot=$payloadRoot",
        "/DRepositoryRoot=$repositoryRoot",
        "/DInstallerOutput=$outputDirectory",
        '/DLocalValidation=1',
        (Join-Path $repositoryRoot 'installer\DuskFlowFence.iss'))
    & $innoCompiler @innoArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup local validation compilation failed with exit code $LASTEXITCODE."
    }

    $installerAsset = Join-Path $outputDirectory $assetName
    if (-not (Test-Path -LiteralPath $installerAsset -PathType Leaf)) {
        throw "Local validation installer was not created: $installerAsset"
    }
    if ((Get-AuthenticodeSignature -LiteralPath $installerAsset).Status -ne
        [Management.Automation.SignatureStatus]::NotSigned) {
        throw 'Local validation installer must remain explicitly unsigned.'
    }

    Copy-Item -LiteralPath @(
        'LICENSE',
        'README.md',
        'SECURITY.md',
        'THIRD-PARTY-NOTICES.md',
        'THIRD-PARTY-LICENSE-DOTNET-MIT.txt',
        'THIRD-PARTY-LICENSE-INNO-SETUP.txt') -Destination $outputDirectory
    Copy-DuskFlowFenceReleaseDocuments `
        -RepositoryRoot $repositoryRoot `
        -DestinationRoot $outputDirectory
    $releaseRuntimeNotice = Copy-DuskFlowFenceRuntimeNotice `
        -RepositoryRoot $repositoryRoot `
        -DestinationRoot $outputDirectory `
        -RuntimeVersion $DuskFlowFenceApprovedRuntimePackVersion
    $localNoticePath = Join-Path $outputDirectory 'LOCAL-VALIDATION.txt'
    Copy-Item -LiteralPath 'installer\LOCAL-VALIDATION-NOTICE.txt' -Destination $localNoticePath
    'UNSIGNED LOCAL VALIDATION: update feed disabled; not for publication or distribution.' |
        Set-Content -LiteralPath (Join-Path $outputDirectory 'SIGNING-STATUS.txt') -Encoding utf8NoBOM

    $manifest = [ordered]@{
        schemaVersion = 1
        product = 'DuskFlowFence'
        version = $Version
        license = 'AGPL-3.0-only'
        buildKind = 'local-validation'
        publishable = $false
        updateFeedEnabled = $false
        runtimeIdentifier = 'win-x64'
        selfContained = $true
        portable = $false
        arm64 = $false
        windowsX64AssetName = $assetName
        signingStatus = 'unsigned-local-validation'
        worktreePolicy = 'dirty-local-allowed'
        sourceCommit = $sourceCommit
        sourceTreeDirty = $sourceTreeDirty
        installerBuilder = 'Inno Setup 6.7.3'
        sdkVersion = $sdkVersion
        runtimePacks = [ordered]@{
            'Microsoft.NETCore.App' = $runtimeAudit.NetCoreVersion
            'Microsoft.WindowsDesktop.App' = $runtimeAudit.WindowsDesktopVersion
        }
        auditedDepsFiles = $runtimeAudit.DepsFileCount
        dotNetRuntimeThirdPartyNotice = $releaseRuntimeNotice.RelativePath
        dotNetRuntimeThirdPartyNoticeSha256 = $releaseRuntimeNotice.Sha256
        leakTestingTool = [ordered]@{
            path = 'tools/leak-testing/DuskFlowFence.Tests.Leak.exe'
            selfContained = $true
            installed = $false
            runtimePackVersion = $leakToolRuntimeAudit.NetCoreVersion
            buildManifest = 'local-validation-manifest.json'
            payloadRoot = '../payload'
        }
    }
    $manifest | ConvertTo-Json -Depth 4 |
        Set-Content -LiteralPath (Join-Path $outputDirectory 'local-validation-manifest.json') -Encoding utf8NoBOM

    Write-DuskFlowFenceSha256Manifest -Directory $outputDirectory

    foreach ($line in Get-Content -LiteralPath (Join-Path $outputDirectory 'SHA256SUMS.txt')) {
        if ($line -notmatch '^([A-F0-9]{64}) \*(.+)$') {
            throw "Invalid SHA256SUMS line: $line"
        }
        $relativePath = $Matches[2]
        if ($relativePath.Contains('\') -or
            $relativePath.Split('/') -contains '..') {
            throw "Unsafe SHA256SUMS path: $relativePath"
        }
        $hashedPath = Join-Path $outputDirectory $relativePath.Replace('/', '\')
        $actualHash = (Get-FileHash -LiteralPath $hashedPath -Algorithm SHA256).Hash
        if ($actualHash -ne $Matches[1]) {
            throw "SHA-256 verification failed for $($Matches[2])."
        }
    }

    & (Join-Path $PSScriptRoot 'Test-ReleaseInfrastructure.ps1') -PayloadRoot $payloadRoot -LocalValidationDirectory $outputDirectory

    $installerHash = (Get-FileHash -LiteralPath $installerAsset -Algorithm SHA256).Hash
    Write-Host "Local validation installer: $installerAsset"
    Write-Host "SHA256: $installerHash"
}
finally {
    Pop-Location
}
