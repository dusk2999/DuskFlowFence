Set-StrictMode -Version Latest

$DuskFlowFenceRequiredSdkVersion = '10.0.301'
$DuskFlowFenceApprovedRuntimePackVersion = '10.0.9'
$DuskFlowFenceRuntimeNoticeRelativePath = 'third-party/dotnet-runtime/THIRD-PARTY-NOTICES.TXT'
$DuskFlowFenceReleaseDocumentRelativePaths = @(
    'docs/duskflowfence/product-requirements.md',
    'docs/duskflowfence/technical-architecture.md',
    'docs/duskflowfence/acceptance-test-matrix.md',
    'docs/duskflowfence/maintenance-cli.md',
    'docs/duskflowfence/user-guide.zh-CN.md'
)

function Resolve-DuskFlowFenceDotNet {
    [CmdletBinding()]
    param(
        [string] $RequiredVersion = $DuskFlowFenceRequiredSdkVersion
    )

    $candidates = [Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $userDotNet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
        if (Test-Path -LiteralPath $userDotNet -PathType Leaf) {
            $candidates.Add([IO.Path]::GetFullPath($userDotNet))
        }
    }
    $pathDotNet = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -ne $pathDotNet -and -not $candidates.Contains($pathDotNet.Source)) {
        $candidates.Add($pathDotNet.Source)
    }

    foreach ($candidate in $candidates) {
        $actualVersion = (& $candidate --version 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and [string]::Equals(
                $actualVersion,
                $RequiredVersion,
                [StringComparison]::Ordinal)) {
            return $candidate
        }
    }

    throw "Could not find a dotnet host that selects required SDK $RequiredVersion. Put it first on PATH or install it below the current user's .dotnet directory."
}

function Assert-DuskFlowFenceDotNetSdk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $DotNetPath,
        [string] $RequiredVersion = $DuskFlowFenceRequiredSdkVersion
    )

    $actualVersion = (& $DotNetPath --version 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Could not execute $DotNetPath --version."
    }

    if (-not [string]::Equals(
            $actualVersion,
            $RequiredVersion,
            [StringComparison]::Ordinal)) {
        throw "DuskFlowFence releases require .NET SDK $RequiredVersion exactly; $DotNetPath selected $actualVersion."
    }
    return $actualVersion
}

function Get-DuskFlowFenceRuntimePackAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Root,
        [string] $ApprovedVersion = $DuskFlowFenceApprovedRuntimePackVersion,
        [switch] $RequireWindowsDesktop
    )

    $fullRoot = [IO.Path]::GetFullPath($Root)
    if (-not (Test-Path -LiteralPath $fullRoot -PathType Container)) {
        throw "Runtime-pack audit root is missing: $fullRoot"
    }

    $depsFiles = @(Get-ChildItem -LiteralPath $fullRoot -Recurse -File -Filter '*.deps.json' |
        Sort-Object FullName)
    if ($depsFiles.Count -eq 0) {
        throw "No .deps.json files were found below $fullRoot."
    }

    $windowsDesktopSeen = $false
    $auditedFiles = [Collections.Generic.List[string]]::new()
    foreach ($depsFile in $depsFiles) {
        try {
            $deps = Get-Content -LiteralPath $depsFile.FullName -Raw | ConvertFrom-Json
        }
        catch {
            throw "Invalid deps.json $($depsFile.FullName): $($_.Exception.Message)"
        }

        $librariesProperty = $deps.PSObject.Properties['libraries']
        if ($null -eq $librariesProperty -or $null -eq $librariesProperty.Value) {
            throw "deps.json does not contain libraries: $($depsFile.FullName)"
        }

        $libraryNames = @($librariesProperty.Value.PSObject.Properties.Name)
        $netCoreEntries = @($libraryNames | Where-Object {
                $_ -match '^runtimepack\.Microsoft\.NETCore\.App\.Runtime\.win-x64/(.+)$'
            })
        if ($netCoreEntries.Count -ne 1) {
            throw "deps.json must contain exactly one win-x64 Microsoft.NETCore.App runtime pack: $($depsFile.FullName)"
        }
        $netCoreVersion = $netCoreEntries[0].Substring($netCoreEntries[0].LastIndexOf('/') + 1)
        if (-not [string]::Equals(
                $netCoreVersion,
                $ApprovedVersion,
                [StringComparison]::Ordinal)) {
            throw "Unapproved Microsoft.NETCore.App runtime pack $netCoreVersion in $($depsFile.FullName); expected $ApprovedVersion."
        }

        $windowsDesktopEntries = @($libraryNames | Where-Object {
                $_ -match '^runtimepack\.Microsoft\.WindowsDesktop\.App\.Runtime\.win-x64/(.+)$'
            })
        if ($windowsDesktopEntries.Count -gt 1) {
            throw "deps.json contains multiple win-x64 Microsoft.WindowsDesktop.App runtime packs: $($depsFile.FullName)"
        }
        if ($windowsDesktopEntries.Count -eq 1) {
            $windowsDesktopSeen = $true
            $windowsDesktopVersion = $windowsDesktopEntries[0].Substring(
                $windowsDesktopEntries[0].LastIndexOf('/') + 1)
            if (-not [string]::Equals(
                    $windowsDesktopVersion,
                    $ApprovedVersion,
                    [StringComparison]::Ordinal)) {
                throw "Unapproved Microsoft.WindowsDesktop.App runtime pack $windowsDesktopVersion in $($depsFile.FullName); expected $ApprovedVersion."
            }
        }

        $auditedFiles.Add([IO.Path]::GetRelativePath($fullRoot, $depsFile.FullName).Replace('\', '/'))
    }

    if ($RequireWindowsDesktop -and -not $windowsDesktopSeen) {
        throw "No Microsoft.WindowsDesktop.App runtime pack was found below $fullRoot."
    }

    return [pscustomobject]@{
        SdkVersion = $DuskFlowFenceRequiredSdkVersion
        NetCoreVersion = $ApprovedVersion
        WindowsDesktopVersion = $RequireWindowsDesktop ? $ApprovedVersion : $null
        DepsFileCount = $auditedFiles.Count
        DepsFiles = @($auditedFiles)
    }
}

function Get-DuskFlowFenceRuntimeNoticeSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $RepositoryRoot,
        [string] $RuntimeVersion = $DuskFlowFenceApprovedRuntimePackVersion
    )

    $fullRepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot)
    $packageFolders = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($searchRootName in @('src', 'tests')) {
        $searchRoot = Join-Path $fullRepositoryRoot $searchRootName
        if (-not (Test-Path -LiteralPath $searchRoot -PathType Container)) {
            continue
        }
        foreach ($assetsFile in Get-ChildItem -LiteralPath $searchRoot -Recurse -File -Filter 'project.assets.json') {
            try {
                $assets = Get-Content -LiteralPath $assetsFile.FullName -Raw | ConvertFrom-Json
            }
            catch {
                continue
            }

            $foldersProperty = $assets.PSObject.Properties['packageFolders']
            if ($null -eq $foldersProperty -or $null -eq $foldersProperty.Value) {
                continue
            }
            foreach ($folder in $foldersProperty.Value.PSObject.Properties.Name) {
                if (-not [string]::IsNullOrWhiteSpace($folder)) {
                    [void] $packageFolders.Add([IO.Path]::GetFullPath($folder))
                }
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:NUGET_PACKAGES)) {
        [void] $packageFolders.Add([IO.Path]::GetFullPath($env:NUGET_PACKAGES))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        [void] $packageFolders.Add(
            [IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.nuget\packages')))
    }

    $candidates = [Collections.Generic.List[string]]::new()
    foreach ($packageFolder in $packageFolders) {
        $candidate = Join-Path $packageFolder (
            "microsoft.netcore.app.runtime.win-x64\$RuntimeVersion\THIRD-PARTY-NOTICES.TXT")
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $item = Get-Item -LiteralPath $candidate -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "The .NET runtime notice is a reparse point: $candidate"
            }
            $candidates.Add($item.FullName)
        }
    }

    if ($candidates.Count -eq 0) {
        throw "Could not locate the original .NET runtime $RuntimeVersion THIRD-PARTY-NOTICES.TXT in any restored package folder."
    }

    $hashes = @($candidates | ForEach-Object {
            (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash
        } | Sort-Object -Unique)
    if ($hashes.Count -ne 1) {
        throw "Restored .NET runtime $RuntimeVersion notice files do not have identical content."
    }

    return [pscustomobject]@{
        Path = $candidates[0]
        Sha256 = $hashes[0]
        RuntimeVersion = $RuntimeVersion
    }
}

function Copy-DuskFlowFenceRuntimeNotice {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $RepositoryRoot,
        [Parameter(Mandatory = $true)] [string] $DestinationRoot,
        [string] $RuntimeVersion = $DuskFlowFenceApprovedRuntimePackVersion
    )

    $source = Get-DuskFlowFenceRuntimeNoticeSource `
        -RepositoryRoot $RepositoryRoot `
        -RuntimeVersion $RuntimeVersion
    $destination = Join-Path $DestinationRoot (
        $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\'))
    $destinationDirectory = [IO.Path]::GetDirectoryName($destination)
    New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null
    Copy-Item -LiteralPath $source.Path -Destination $destination -Force
    $destinationHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
    if (-not [string]::Equals(
            $source.Sha256,
            $destinationHash,
            [StringComparison]::Ordinal)) {
        throw "The copied .NET runtime notice does not match its original package file: $destination"
    }

    return [pscustomobject]@{
        Path = $destination
        RelativePath = $DuskFlowFenceRuntimeNoticeRelativePath
        Sha256 = $destinationHash
        RuntimeVersion = $RuntimeVersion
    }
}

function Copy-DuskFlowFenceReleaseDocuments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $RepositoryRoot,
        [Parameter(Mandatory = $true)] [string] $DestinationRoot
    )

    foreach ($relativePath in $DuskFlowFenceReleaseDocumentRelativePaths) {
        $source = Join-Path $RepositoryRoot $relativePath.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Required release document is missing: $source"
        }
        $destination = Join-Path $DestinationRoot $relativePath.Replace('/', '\')
        New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($destination)) |
            Out-Null
        Copy-Item -LiteralPath $source -Destination $destination -Force
    }
}

function Write-DuskFlowFenceSha256Manifest {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $Directory)

    $fullDirectory = [IO.Path]::GetFullPath($Directory)
    $manifestPath = Join-Path $fullDirectory 'SHA256SUMS.txt'
    $hashLines = foreach ($file in Get-ChildItem -LiteralPath $fullDirectory -Recurse -File |
            Where-Object { $_.FullName -ne $manifestPath } |
            Sort-Object FullName) {
        $relativePath = [IO.Path]::GetRelativePath($fullDirectory, $file.FullName).Replace('\', '/')
        if ($relativePath -match '(^|/)\.\.(/|$)') {
            throw "Refusing to hash a file outside the output directory: $($file.FullName)"
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        "$hash *$relativePath"
    }
    $hashLines | Set-Content -LiteralPath $manifestPath -Encoding ascii
}
