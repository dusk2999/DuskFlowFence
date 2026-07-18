Set-StrictMode -Version Latest

$DuskFlowFenceFormalPayloadComponents = [ordered]@{
    App = 'App/DuskFlowFence.App.exe'
    Service = 'Service/DuskFlowFence.Service.exe'
    CoreShim = 'CoreShim/DuskFlowFence.CoreShim.exe'
    DnsBroker = 'DnsBroker/DuskFlowFence.DnsBroker.exe'
    DirectRelay = 'DirectRelay/DuskFlowFence.DirectRelay.exe'
    Maintenance = 'Maintenance/DuskFlowFence.Maintenance.exe'
}

$DuskFlowFenceRequiredReleaseScenarios = [ordered]@{
    'wired-campus-wifi-mobile-xray' = 'xray'
    'wifi-campus-usb-mobile-xray' = 'xray'
    'mobile-loss-blocked-xray' = 'xray'
    'mobile-loss-temporary-campus-override-xray' = 'xray'
    'mobile-restore-revokes-override-xray' = 'xray'
    'node-switch-subscription-xray' = 'xray'
    'wired-campus-wifi-mobile-sing-box' = 'sing-box'
    'app-explicit-exit-restores' = 'xray'
    'app-crash-restores' = 'xray'
    'service-restart-journal-first' = 'xray'
}

function Assert-DuskFlowFencePathWithinRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $AllowedRoot,
        [switch] $AllowMissing
    )

    $fullPath = [IO.Path]::GetFullPath($Path)
    $fullRoot = [IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\')
    $rootPrefix = $fullRoot + '\'
    if (-not [string]::Equals(
            $fullPath,
            $fullRoot,
            [StringComparison]::OrdinalIgnoreCase) -and
        -not $fullPath.StartsWith(
            $rootPrefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is outside the allowed release root: $fullPath"
    }

    $volumeRoot = [IO.Path]::GetPathRoot($fullPath)
    if ([string]::IsNullOrWhiteSpace($volumeRoot)) {
        throw "Path does not have a stable volume root: $fullPath"
    }
    $current = $volumeRoot
    if ((Get-Item -LiteralPath $current -Force).Attributes.HasFlag(
            [IO.FileAttributes]::ReparsePoint)) {
        throw "Release path volume root is a reparse point: $current"
    }
    $relative = [IO.Path]::GetRelativePath($volumeRoot, $fullPath)
    $missingSeen = $false
    foreach ($component in $relative.Split(
            [char[]]@('\', '/'),
            [StringSplitOptions]::RemoveEmptyEntries)) {
        $current = Join-Path $current $component
        if (-not (Test-Path -LiteralPath $current)) {
            $missingSeen = $true
            if (-not $AllowMissing) {
                throw "Release path is missing: $current"
            }
            continue
        }
        if ($missingSeen) {
            throw "A descendant exists below a missing release path component: $current"
        }
        $item = Get-Item -LiteralPath $current -Force
        if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
            throw "Release path contains a reparse point: $current"
        }
    }
    return $fullPath
}

function Get-DuskFlowFenceCertificateSpkiSha256 {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)

    $spki = $Certificate.PublicKey.ExportSubjectPublicKeyInfo()
    return [Convert]::ToHexString(
        [Security.Cryptography.SHA256]::HashData($spki))
}

function Get-DuskFlowFenceSigningCertificate {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $Thumbprint)

    if ($Thumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
        throw 'Signing certificate thumbprint must be exactly 40 hexadecimal characters.'
    }
    $normalized = $Thumbprint.ToUpperInvariant()
    $matches = [Collections.Generic.List[object]]::new()
    foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
        if (-not (Test-Path -LiteralPath $storePath)) {
            continue
        }
        foreach ($certificate in Get-ChildItem -LiteralPath $storePath) {
            if ([string]::Equals(
                    $certificate.Thumbprint,
                    $normalized,
                    [StringComparison]::OrdinalIgnoreCase)) {
                $matches.Add($certificate)
            }
        }
    }
    if ($matches.Count -ne 1) {
        throw "Formal signing requires exactly one certificate with thumbprint $normalized in CurrentUser/My or LocalMachine/My."
    }
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]$matches[0]
    if (-not $certificate.HasPrivateKey -or
        [DateTimeOffset]::Now -lt $certificate.NotBefore -or
        [DateTimeOffset]::Now -gt $certificate.NotAfter) {
        throw 'Formal signing certificate must have an accessible private key and be currently valid.'
    }
    $codeSigningOid = '1.3.6.1.5.5.7.3.3'
    $enhancedKeyUsage = @($certificate.Extensions |
        Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] })
    if ($enhancedKeyUsage.Count -ne 1 -or
        @($enhancedKeyUsage[0].EnhancedKeyUsages |
            Where-Object { $_.Value -eq $codeSigningOid }).Count -ne 1) {
        throw 'Formal signing certificate must explicitly permit code signing.'
    }
    return [pscustomobject]@{
        Certificate = $certificate
        Thumbprint = $normalized
        SpkiSha256 = Get-DuskFlowFenceCertificateSpkiSha256 -Certificate $certificate
    }
}

function Assert-DuskFlowFenceRepositoryPart {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Value,
        [Parameter(Mandatory = $true)] [string] $ParameterName
    )

    if ([string]::IsNullOrWhiteSpace($Value) -or
        $Value.Length -gt 100 -or
        $Value -notmatch '^[A-Za-z0-9_.-]+$') {
        throw "$ParameterName must be explicit and contain only GitHub repository name characters."
    }
}

function Assert-DuskFlowFenceStableVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $Version)

    $parsed = $null
    if (-not [Version]::TryParse($Version, [ref] $parsed) -or
        $Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$' -or
        $parsed.Major -gt 255 -or
        $parsed.Minor -gt 255 -or
        $parsed.Build -gt 65535) {
        throw 'Version must be a three-part stable Windows version, for example 1.2.3.'
    }
}

function Get-DuskFlowFenceGitHubRepositoryIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $OriginUrl)

    $match = [regex]::Match(
        $OriginUrl.Trim(),
        '^(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)(?<owner>[A-Za-z0-9_.-]+)/(?<name>[A-Za-z0-9_.-]+?)(?:\.git)?/?$',
        [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $match.Success) {
        throw 'origin must be an HTTPS or SSH github.com repository URL without credentials.'
    }

    return [pscustomobject]@{
        Owner = $match.Groups['owner'].Value
        Name = $match.Groups['name'].Value
        CanonicalUrl = "https://github.com/$($match.Groups['owner'].Value)/$($match.Groups['name'].Value).git"
    }
}

function Assert-DuskFlowFenceOriginMatchesRepository {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $OriginUrl,
        [Parameter(Mandatory = $true)] [string] $RepositoryOwner,
        [Parameter(Mandatory = $true)] [string] $RepositoryName
    )

    Assert-DuskFlowFenceRepositoryPart $RepositoryOwner 'RepositoryOwner'
    Assert-DuskFlowFenceRepositoryPart $RepositoryName 'RepositoryName'
    $identity = Get-DuskFlowFenceGitHubRepositoryIdentity -OriginUrl $OriginUrl
    if (-not [string]::Equals(
            $identity.Owner,
            $RepositoryOwner,
            [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals(
            $identity.Name,
            $RepositoryName,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "origin points to $($identity.Owner)/$($identity.Name), not the explicit $RepositoryOwner/$RepositoryName repository."
    }

    return $identity
}

function Assert-DuskFlowFenceRemoteTagOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $TagName,
        [Parameter(Mandatory = $true)] [string] $HeadCommit,
        [Parameter(Mandatory = $true)] [string] $LocalTagObject,
        [AllowEmptyCollection()] [string[]] $Lines
    )

    if ($HeadCommit -notmatch '^[A-Fa-f0-9]{40}$') {
        throw 'HEAD is not a full Git commit identifier.'
    }

    $direct = [Collections.Generic.List[string]]::new()
    $peeled = [Collections.Generic.List[string]]::new()
    foreach ($line in @($Lines)) {
        if ($line -notmatch '^([A-Fa-f0-9]{40})\s+(.+)$') {
            throw "origin returned an invalid tag record: $line"
        }
        if ($Matches[2] -ceq "refs/tags/$TagName") {
            $direct.Add($Matches[1])
        }
        elseif ($Matches[2] -ceq "refs/tags/$TagName^{}") {
            $peeled.Add($Matches[1])
        }
        else {
            throw "origin returned an unexpected tag reference: $($Matches[2])"
        }
    }

    if ($direct.Count -ne 1 -or $peeled.Count -ne 1) {
        throw "origin must expose exactly one annotated $TagName tag object and one peeled commit."
    }
    if ($LocalTagObject -notmatch '^[A-Fa-f0-9]{40}$' -or
        -not [string]::Equals(
            $direct[0],
            $LocalTagObject,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "origin tag object $TagName does not exactly match the local tag object."
    }
    $remoteCommit = $peeled[0]
    if (-not [string]::Equals(
            $remoteCommit,
            $HeadCommit,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "origin tag $TagName does not resolve to HEAD $HeadCommit."
    }

    return [pscustomobject]@{
        TagObject = $direct[0].ToLowerInvariant()
        Commit = $remoteCommit.ToLowerInvariant()
    }
}

function Invoke-DuskFlowFenceGit {
    param(
        [Parameter(Mandatory = $true)] [string] $RepositoryRoot,
        [Parameter(Mandatory = $true)] [string[]] $Arguments
    )

    $output = @(& git -C $RepositoryRoot @Arguments 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed:`n$($output -join "`n")"
    }
    return @($output | ForEach-Object { $_.ToString() })
}

function Assert-DuskFlowFenceFormalSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $RepositoryRoot,
        [Parameter(Mandatory = $true)] [string] $Version,
        [Parameter(Mandatory = $true)] [string] $RepositoryOwner,
        [Parameter(Mandatory = $true)] [string] $RepositoryName
    )

    Assert-DuskFlowFenceStableVersion $Version
    $fullRoot = [IO.Path]::GetFullPath($RepositoryRoot)
    $topLevel = @(Invoke-DuskFlowFenceGit $fullRoot @('rev-parse', '--show-toplevel'))
    if ($topLevel.Count -ne 1 -or
        -not [string]::Equals(
            [IO.Path]::GetFullPath($topLevel[0]),
            $fullRoot,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'RepositoryRoot must be the exact Git worktree root.'
    }

    $status = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'status', '--porcelain', '--untracked-files=all'))
    if ($status.Count -ne 0) {
        throw 'Formal releases require a completely clean worktree; dirty overrides are forbidden.'
    }

    $head = @(Invoke-DuskFlowFenceGit $fullRoot @('rev-parse', 'HEAD'))
    if ($head.Count -ne 1 -or $head[0] -notmatch '^[A-Fa-f0-9]{40}$') {
        throw 'Could not determine the full source commit.'
    }
    $headCommit = $head[0].ToLowerInvariant()
    $tagName = "v$Version"
    $localTagObjectOutput = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'rev-parse', '--verify', "refs/tags/$tagName"))
    if ($localTagObjectOutput.Count -ne 1 -or
        $localTagObjectOutput[0] -notmatch '^[A-Fa-f0-9]{40}$') {
        throw "Could not resolve the exact local tag object $tagName."
    }
    $localTagObject = $localTagObjectOutput[0].ToLowerInvariant()
    $localTagType = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'cat-file', '-t', "refs/tags/$tagName"))
    if ($localTagType.Count -ne 1 -or $localTagType[0] -cne 'tag') {
        throw "Formal releases require $tagName to be an annotated tag object."
    }
    $localTag = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'rev-parse', '--verify', "refs/tags/$tagName^{commit}"))
    if ($localTag.Count -ne 1 -or
        -not [string]::Equals(
            $localTag[0],
            $headCommit,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "HEAD must be the exact commit named by local tag $tagName."
    }

    $origin = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'remote', 'get-url', 'origin'))
    if ($origin.Count -ne 1) {
        throw 'Formal releases require exactly one origin fetch URL.'
    }
    $repository = Assert-DuskFlowFenceOriginMatchesRepository `
        -OriginUrl $origin[0] `
        -RepositoryOwner $RepositoryOwner `
        -RepositoryName $RepositoryName

    $remoteLines = @(Invoke-DuskFlowFenceGit $fullRoot @(
            'ls-remote', '--exit-code', '--tags', 'origin',
            "refs/tags/$tagName", "refs/tags/$tagName^{}"))
    $remoteTag = Assert-DuskFlowFenceRemoteTagOutput `
        -TagName $tagName `
        -HeadCommit $headCommit `
        -LocalTagObject $localTagObject `
        -Lines $remoteLines

    return [pscustomobject]@{
        SourceCommit = $headCommit
        TagName = $tagName
        TagObject = $localTagObject
        OriginUrl = $repository.CanonicalUrl
        RemoteTagObject = $remoteTag.TagObject
        RemoteTagCommit = $remoteTag.Commit
        SourceTreeDirty = $false
    }
}

function Assert-DuskFlowFenceSigningConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $SignToolPath,
        [Parameter(Mandatory = $true)] [string] $SignCertificateThumbprint,
        [Parameter(Mandatory = $true)] [string] $SignTimestampUrl
    )

    $fullPath = [IO.Path]::GetFullPath($SignToolPath)
    if ([Uri]::new($fullPath).IsUnc -or
        -not (Test-Path -LiteralPath $fullPath -PathType Leaf) -or
        (Get-Item -LiteralPath $fullPath -Force).Attributes.HasFlag(
            [IO.FileAttributes]::ReparsePoint) -or
        -not [string]::Equals(
            [IO.Path]::GetFileName($fullPath),
            'signtool.exe',
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Formal releases require a regular signtool.exe file.'
    }
    $windowsKitsRoots = @(
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86),
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { [IO.Path]::GetFullPath((Join-Path $_ 'Windows Kits\10\bin')).TrimEnd('\') + '\' }
    if (@($windowsKitsRoots | Where-Object {
                $fullPath.StartsWith($_, [StringComparison]::OrdinalIgnoreCase)
            }).Count -eq 0) {
        throw 'Formal releases require signtool.exe from the installed Windows 10/11 SDK bin directory.'
    }
    $sdkRoot = @($windowsKitsRoots | Where-Object {
            $fullPath.StartsWith($_, [StringComparison]::OrdinalIgnoreCase)
        })[0].TrimEnd('\')
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $fullPath -AllowedRoot $sdkRoot)
    $signToolSignature = Get-AuthenticodeSignature -LiteralPath $fullPath
    if ($signToolSignature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signToolSignature.SignerCertificate -or
        $signToolSignature.SignerCertificate.Subject -notmatch '(?i)\bMicrosoft Corporation\b') {
        throw 'Formal releases require a valid Microsoft-signed Windows SDK signtool.exe.'
    }
    if ($SignCertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
        throw 'Formal releases require an explicit 40-hex SHA-1 certificate thumbprint.'
    }
    $timestamp = $null
    if (-not [Uri]::TryCreate(
            $SignTimestampUrl,
            [UriKind]::Absolute,
            [ref] $timestamp) -or
        $timestamp.Scheme -ne 'https' -or
        -not [string]::IsNullOrEmpty($timestamp.UserInfo)) {
        throw 'Formal releases require an absolute credential-free HTTPS timestamp URL.'
    }

    return [pscustomobject]@{
        SignToolPath = $fullPath
        CertificateThumbprint = $SignCertificateThumbprint.ToUpperInvariant()
        TimestampUrl = $timestamp.AbsoluteUri
    }
}

function Assert-DuskFlowFenceAuthenticodeSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $ExpectedThumbprint,
        [switch] $RequireTimestamp
    )

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        -not [string]::Equals(
            $signature.SignerCertificate.Thumbprint,
            $ExpectedThumbprint,
            [StringComparison]::OrdinalIgnoreCase) -or
        ($RequireTimestamp -and $null -eq $signature.TimeStamperCertificate)) {
        throw "Authenticode signature is invalid or uses the wrong certificate: $Path"
    }
    return $signature
}

function Get-DuskFlowFencePayloadComponentRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $PayloadRoot)

    $fullRoot = [IO.Path]::GetFullPath($PayloadRoot)
    $records = foreach ($entry in $DuskFlowFenceFormalPayloadComponents.GetEnumerator()) {
        $relativePath = $entry.Value
        $path = Join-Path $fullRoot $relativePath.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-Item -LiteralPath $path -Force).Attributes.HasFlag(
                [IO.FileAttributes]::ReparsePoint)) {
            throw "Formal payload component is missing or unsafe: $relativePath"
        }
        $item = Get-Item -LiteralPath $path
        [pscustomobject]@{
            component = $entry.Key
            path = $relativePath
            size = $item.Length
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            fileVersion = $item.VersionInfo.FileVersion
            productVersion = $item.VersionInfo.ProductVersion
        }
    }
    return @($records)
}

function Get-DuskFlowFencePayloadInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $PayloadRoot)

    $fullRoot = [IO.Path]::GetFullPath($PayloadRoot)
    [void](Assert-DuskFlowFencePathWithinRoot -Path $fullRoot -AllowedRoot $fullRoot)
    foreach ($entry in Get-ChildItem -LiteralPath $fullRoot -Recurse -Force) {
        if ($entry.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            -not [string]::IsNullOrWhiteSpace([string]$entry.LinkType)) {
            throw "Payload contains a reparse point or link: $($entry.FullName)"
        }
    }

    $records = [Collections.Generic.List[object]]::new()
    foreach ($file in Get-ChildItem -LiteralPath $fullRoot -Recurse -Force -File) {
        $relativePath = [IO.Path]::GetRelativePath($fullRoot, $file.FullName).Replace('\', '/')
        if ([string]::IsNullOrWhiteSpace($relativePath) -or
            [IO.Path]::IsPathRooted($relativePath) -or
            $relativePath.Split('/') -contains '..' -or
            $relativePath.Contains(':')) {
            throw "Payload inventory path is unsafe: $relativePath"
        }
        $records.Add([pscustomobject]@{
                path = $relativePath
                size = $file.Length
                sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            })
    }
    if ($records.Count -eq 0) {
        throw 'Payload inventory cannot be empty.'
    }
    $array = @($records)
    [Array]::Sort(
        $array,
        [Collections.Generic.Comparer[object]]::Create(
            { param($left, $right)
                [StringComparer]::Ordinal.Compare($left.path, $right.path)
            }))
    $duplicates = @($array | Group-Object path -CaseSensitive | Where-Object Count -ne 1)
    if ($duplicates.Count -ne 0) {
        throw 'Payload inventory contains duplicate relative paths.'
    }
    return $array
}

function Get-DuskFlowFencePayloadInventoryDigest {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [object[]] $Inventory)

    if ($Inventory.Count -eq 0) {
        throw 'Payload inventory cannot be empty.'
    }
    $canonical = ($Inventory | ForEach-Object {
            "{0}`t{1}`t{2}" -f $_.path, $_.size, $_.sha256
        }) -join "`n"
    $canonical += "`n"
    return [Convert]::ToHexString(
        [Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes($canonical)))
}

function Get-DuskFlowFenceRequiredProperty {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $properties = @($Object.PSObject.Properties | Where-Object Name -CEQ $Name)
    if ($properties.Count -ne 1 -or $null -eq $properties[0].Value) {
        throw "$Context must contain exactly one '$Name' property."
    }
    return ,$properties[0].Value
}

function Assert-DuskFlowFenceExactPropertySet {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string[]] $Names,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    if ($Object -isnot [pscustomobject]) {
        throw "$Context must be a JSON object."
    }
    $expected = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    foreach ($name in $Names) {
        if ([string]::IsNullOrWhiteSpace($name) -or -not $expected.Add($name)) {
            throw "Internal schema for $Context contains an invalid or duplicate property name."
        }
    }
    $actual = @($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $expected.Count) {
        throw "$Context must contain exactly: $($Names -join ', ')."
    }
    foreach ($name in $actual) {
        if (-not $expected.Contains([string]$name)) {
            throw "$Context contains unknown property '$name'."
        }
    }
    foreach ($name in $Names) {
        [void](Get-DuskFlowFenceRequiredProperty $Object $name $Context)
    }
}

function Assert-DuskFlowFenceExactPropertyNamesAllowNull {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string[]] $Names,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    if ($Object -isnot [pscustomobject]) {
        throw "$Context must be a JSON object."
    }
    $expected = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    foreach ($name in $Names) {
        if ([string]::IsNullOrWhiteSpace($name) -or -not $expected.Add($name)) {
            throw "Internal schema for $Context contains an invalid or duplicate property name."
        }
    }
    $actual = @($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $expected.Count -or
        @($actual | Where-Object { -not $expected.Contains([string]$_) }).Count -ne 0) {
        throw "$Context must contain exactly: $($Names -join ', ')."
    }
}

function Get-DuskFlowFenceRequiredString {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $value = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
        throw "$Context property '$Name' must be a non-empty JSON string."
    }
    return [string]$value
}

function Get-DuskFlowFenceRequiredBoolean {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $value = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($value -isnot [bool]) {
        throw "$Context property '$Name' must be a JSON boolean."
    }
    return [bool]$value
}

function Get-DuskFlowFenceRequiredInteger {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $value = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($value -isnot [byte] -and $value -isnot [sbyte] -and
        $value -isnot [int16] -and $value -isnot [uint16] -and
        $value -isnot [int32] -and $value -isnot [uint32] -and
        $value -isnot [int64] -and $value -isnot [uint64]) {
        throw "$Context property '$Name' must be a JSON integer."
    }
    return [long]$value
}

function Get-DuskFlowFenceRequiredArray {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $value = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($value -isnot [Array]) {
        throw "$Context property '$Name' must be a JSON array."
    }
    return @($value)
}

function Get-DuskFlowFenceRequiredStringArray {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $rawValue = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($rawValue -isnot [Array]) {
        throw "$Context property '$Name' must be a JSON array."
    }
    $values = @($rawValue)
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $values) {
        if ($value -isnot [string] -or
            [string]::IsNullOrWhiteSpace([string]$value) -or
            -not $seen.Add([string]$value)) {
            throw "$Context property '$Name' must be an array of unique, non-empty strings."
        }
    }
    $sorted = [string[]]@($values)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    for ($index = 0; $index -lt $values.Count; $index++) {
        if ($values[$index] -cne $sorted[$index]) {
            throw "$Context property '$Name' must use ordinal sorted order."
        }
    }
    return $values
}

function Get-DuskFlowFenceRequiredObject {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $value = Get-DuskFlowFenceRequiredProperty $Object $Name $Context
    if ($value -isnot [pscustomobject]) {
        throw "$Context property '$Name' must be a JSON object."
    }
    return $value
}

function Read-DuskFlowFenceJsonObject {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $Context,
        [long] $MaximumBytes = 4MB
    )

    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "$Context is missing: $fullPath"
    }
    $item = Get-Item -LiteralPath $fullPath -Force
    if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
        $item.Length -le 0 -or $item.Length -gt $MaximumBytes) {
        throw "$Context is unsafe, empty, or too large: $fullPath"
    }
    try {
        $json = Get-Content -LiteralPath $fullPath -Raw
        $document = ConvertFrom-DuskFlowFenceStrictJsonObject `
            -Json $json -Context $Context
    }
    catch {
        throw "$Context is invalid JSON: $($_.Exception.Message)"
    }
    if ($document -isnot [pscustomobject]) {
        throw "$Context root must be a JSON object."
    }
    return $document
}

function ConvertFrom-DuskFlowFenceStrictJsonObject {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Json,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    $options = [Text.Json.JsonDocumentOptions]::new()
    $options.AllowTrailingCommas = $false
    $options.CommentHandling = [Text.Json.JsonCommentHandling]::Disallow
    $options.MaxDepth = 64
    $strictDocument = [Text.Json.JsonDocument]::Parse($Json, $options)
    try {
        Assert-DuskFlowFenceJsonElementHasUniqueProperties `
            -Element $strictDocument.RootElement `
            -Context '$'
        if ($strictDocument.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object) {
            throw "$Context root must be a JSON object."
        }
    }
    finally {
        $strictDocument.Dispose()
    }
    $document = $Json | ConvertFrom-Json -Depth 64
    if ($document -isnot [pscustomobject]) {
        throw "$Context root must be a JSON object."
    }
    return $document
}

function Assert-DuskFlowFenceJsonElementHasUniqueProperties {
    param(
        [Parameter(Mandatory = $true)] [Text.Json.JsonElement] $Element,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
        $names = [Collections.Generic.HashSet[string]]::new(
            [StringComparer]::Ordinal)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $names.Add($property.Name)) {
                throw "JSON object $Context contains duplicate property '$($property.Name)'."
            }
            Assert-DuskFlowFenceJsonElementHasUniqueProperties `
                -Element $property.Value `
                -Context "$Context.$($property.Name)"
        }
    }
    elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
        $index = 0
        foreach ($item in $Element.EnumerateArray()) {
            Assert-DuskFlowFenceJsonElementHasUniqueProperties `
                -Element $item `
                -Context "$Context[$index]"
            $index++
        }
    }
}

function Test-DuskFlowFencePktmonComponentBinding {
    param(
        [Parameter(Mandatory = $true)] [Text.Json.JsonElement] $Element,
        [Parameter(Mandatory = $true)] [long] $ComponentId,
        [Parameter(Mandatory = $true)] [string[]] $InterfaceIdentities
    )

    if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
        $hasComponentId = $false
        foreach ($property in $Element.EnumerateObject()) {
            if ($property.Name -cin @('Id', 'ComponentId', 'SecondaryId')) {
                $numeric = 0L
                $textValue = $property.Value.ValueKind -eq
                    [Text.Json.JsonValueKind]::String `
                    ? $property.Value.GetString() `
                    : $property.Value.GetRawText()
                if ([long]::TryParse(
                        $textValue,
                        [Globalization.NumberStyles]::None,
                        [Globalization.CultureInfo]::InvariantCulture,
                        [ref]$numeric) -and $numeric -eq $ComponentId) {
                    $hasComponentId = $true
                }
            }
        }
        if ($hasComponentId) {
            $raw = $Element.GetRawText()
            foreach ($identity in $InterfaceIdentities) {
                if (-not [string]::IsNullOrWhiteSpace($identity) -and
                    $raw.IndexOf($identity.Trim('{', '}'),
                        [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    return $true
                }
            }
        }
        foreach ($property in $Element.EnumerateObject()) {
            if (Test-DuskFlowFencePktmonComponentBinding `
                    -Element $property.Value `
                    -ComponentId $ComponentId `
                    -InterfaceIdentities $InterfaceIdentities) {
                return $true
            }
        }
    }
    elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
        foreach ($item in $Element.EnumerateArray()) {
            if (Test-DuskFlowFencePktmonComponentBinding `
                    -Element $item `
                    -ComponentId $ComponentId `
                    -InterfaceIdentities $InterfaceIdentities) {
                return $true
            }
        }
    }
    return $false
}

function Test-DuskFlowFenceAddressInPrefix {
    param(
        [Parameter(Mandatory = $true)] [string] $Address,
        [Parameter(Mandatory = $true)] [string] $Prefix
    )

    $parts = $Prefix.Split('/')
    $network = $null
    $candidate = $null
    $prefixLength = 0
    if ($parts.Count -ne 2 -or
        -not [Net.IPAddress]::TryParse($parts[0], [ref]$network) -or
        -not [Net.IPAddress]::TryParse($Address, [ref]$candidate) -or
        -not [int]::TryParse(
            $parts[1],
            [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture,
            [ref]$prefixLength)) {
        throw "Invalid evidence network prefix: $Prefix"
    }
    $networkBytes = $network.GetAddressBytes()
    $candidateBytes = $candidate.GetAddressBytes()
    if ($networkBytes.Length -ne $candidateBytes.Length -or
        $prefixLength -lt 0 -or $prefixLength -gt ($networkBytes.Length * 8)) {
        return $false
    }
    $wholeBytes = [int][Math]::Floor($prefixLength / 8)
    for ($index = 0; $index -lt $wholeBytes; $index++) {
        if ($networkBytes[$index] -ne $candidateBytes[$index]) { return $false }
    }
    $remaining = $prefixLength % 8
    if ($remaining -eq 0) { return $true }
    $mask = [byte](0xFF -shl (8 - $remaining))
    return ($networkBytes[$wholeBytes] -band $mask) -eq
        ($candidateBytes[$wholeBytes] -band $mask)
}

function Test-DuskFlowFencePublicDestination {
    param([Parameter(Mandatory = $true)] [string] $Address)

    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
        $bytes = $parsed.GetAddressBytes()
        return -not [Net.IPAddress]::IPv6Loopback.Equals($parsed) -and
            -not $parsed.IsIPv6LinkLocal -and
            -not $parsed.IsIPv6Multicast -and
            -not $parsed.IsIPv6SiteLocal -and
            (($bytes[0] -band 0xFE) -ne 0xFC)
    }
    $bytes = $parsed.GetAddressBytes()
    return $bytes[0] -ne 0 -and
        $bytes[0] -ne 10 -and
        $bytes[0] -ne 127 -and
        -not ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -and
        -not ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -and
        -not ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -and
        -not ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127) -and
        $bytes[0] -lt 224
}

function Assert-DuskFlowFenceEvidenceFileRecord {
    param(
        [Parameter(Mandatory = $true)] [object] $Record,
        [Parameter(Mandatory = $true)] [string] $EvidenceDirectory
    )

    Assert-DuskFlowFenceExactPropertySet `
        -Object $Record -Names @('name', 'size', 'sha256') -Context 'evidence file'
    $name = Get-DuskFlowFenceRequiredString $Record 'name' 'evidence file'
    if ([string]::IsNullOrWhiteSpace($name) -or
        -not [string]::Equals(
            [IO.Path]::GetFileName($name),
            $name,
            [StringComparison]::Ordinal)) {
        throw "Evidence file name is unsafe: $name"
    }
    $path = Join-Path $EvidenceDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
        (Get-Item -LiteralPath $path -Force).Attributes.HasFlag(
            [IO.FileAttributes]::ReparsePoint)) {
        throw "Evidence file is missing or unsafe: $name"
    }
    $expectedSize = Get-DuskFlowFenceRequiredInteger $Record 'size' 'evidence file'
    $expectedHash = Get-DuskFlowFenceRequiredString $Record 'sha256' 'evidence file'
    $item = Get-Item -LiteralPath $path
    $maximumSize = switch ($name) {
        'capture.etl' { 512MB }
        'capture-campus.pcapng' { 512MB }
        'capture-mobile.pcapng' { 512MB }
        'pktmon-components.json' { 8MB }
        'report.json' { 8MB }
        'service-evidence.json' { 4MB }
        'lifecycle-report.json' { 8MB }
        default { throw "Unexpected evidence file name: $name" }
    }
    if ($item.Length -le 0 -or $item.Length -gt $maximumSize -or
        $expectedSize -ne $item.Length -or
        $expectedHash -notmatch '^[A-Fa-f0-9]{64}$' -or
        -not [string]::Equals(
            $expectedHash,
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Evidence file hash or size does not match: $name"
    }
    return $name
}

function Assert-DuskFlowFenceRuntimeBindingSnapshot {
    param(
        [Parameter(Mandatory = $true)] [object] $Snapshot,
        [Parameter(Mandatory = $true)] [string] $ExpectedState,
        [Parameter(Mandatory = $true)] [string] $PayloadInventorySha256,
        [Parameter(Mandatory = $true)] [object[]] $PayloadInventory,
        [Parameter(Mandatory = $true)] [string] $Context
    )

    Assert-DuskFlowFenceExactPropertySet `
        -Object $Snapshot `
        -Names @(
            'capturedAt',
            'state',
            'installedRoot',
            'installedPayloadInventorySha256',
            'serviceReadiness',
            'journal',
            'processes') `
        -Context $Context
    if ((Get-DuskFlowFenceRequiredString $Snapshot 'state' $Context) -cne
            $ExpectedState -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString `
                $Snapshot 'installedPayloadInventorySha256' $Context),
            $PayloadInventorySha256,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Context state or installed full payload inventory digest is invalid."
    }
    $installedRoot = Get-DuskFlowFenceRequiredString `
        $Snapshot 'installedRoot' $Context
    if (-not [IO.Path]::IsPathFullyQualified($installedRoot) -or
        [IO.Path]::GetFileName($installedRoot) -cne 'DuskFlowFence') {
        throw "$Context installed root is not the fixed DuskFlowFence installation root."
    }
    $capturedAt = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $Snapshot 'capturedAt' $Context),
            [ref]$capturedAt) -or
        $capturedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(10)) {
        throw "$Context capturedAt is invalid."
    }

    $readiness = Get-DuskFlowFenceRequiredObject `
        $Snapshot 'serviceReadiness' $Context
    Assert-DuskFlowFenceExactPropertySet `
        -Object $readiness `
        -Names @(
            'instanceId',
            'processId',
            'processStartedAt',
            'publishedAt',
            'serviceVersion',
            'bootstrapRecovery',
            'ipcFirstInstanceOwned') `
        -Context "$Context readiness"
    $instanceId = [Guid]::Empty
    $processStartedAt = [DateTimeOffset]::MinValue
    $publishedAt = [DateTimeOffset]::MinValue
    $servicePid = Get-DuskFlowFenceRequiredInteger `
        $readiness 'processId' "$Context readiness"
    if (-not [Guid]::TryParse(
            (Get-DuskFlowFenceRequiredString `
                $readiness 'instanceId' "$Context readiness"),
            [ref]$instanceId) -or $instanceId -eq [Guid]::Empty -or
        $servicePid -le 0 -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString `
                $readiness 'processStartedAt' "$Context readiness"),
            [ref]$processStartedAt) -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString `
                $readiness 'publishedAt' "$Context readiness"),
            [ref]$publishedAt) -or
        $publishedAt -lt $processStartedAt -or
        $publishedAt -gt $capturedAt.AddSeconds(5) -or
        (Get-DuskFlowFenceRequiredString `
                $readiness 'bootstrapRecovery' "$Context readiness") -cne 'Clean' -or
        -not (Get-DuskFlowFenceRequiredBoolean `
                $readiness 'ipcFirstInstanceOwned' "$Context readiness")) {
        throw "$Context readiness does not attest clean journal-first bootstrap and IPC ownership."
    }
    [void](Get-DuskFlowFenceRequiredString `
        $readiness 'serviceVersion' "$Context readiness")

    $processes = @(Get-DuskFlowFenceRequiredArray `
        $Snapshot 'processes' $Context)
    $expectedRoles = $ExpectedState -ceq 'activeProtection' ? @(
        'app',
        'coreShim',
        'directRelay',
        'dnsBroker',
        'realCore',
        'service',
        'v2rayN') : @('service')
    if ($processes.Count -ne $expectedRoles.Count) {
        throw "$Context live process count does not match state $ExpectedState."
    }
    $byRole = [ordered]@{}
    foreach ($process in $processes) {
        Assert-DuskFlowFenceExactPropertySet `
            -Object $process `
            -Names @(
                'role',
                'processId',
                'startedAt',
                'imagePath',
                'size',
                'sha256',
                'expectedIdentity') `
            -Context "$Context live process"
        $role = Get-DuskFlowFenceRequiredString `
            $process 'role' "$Context live process"
        $startedAt = [DateTimeOffset]::MinValue
        if ($role -cnotin $expectedRoles -or $byRole.Contains($role) -or
            (Get-DuskFlowFenceRequiredInteger `
                $process 'processId' "$Context live process") -le 0 -or
            -not [DateTimeOffset]::TryParse(
                (Get-DuskFlowFenceRequiredString `
                    $process 'startedAt' "$Context live process"),
                [ref]$startedAt) -or
            -not [IO.Path]::IsPathFullyQualified(
                (Get-DuskFlowFenceRequiredString `
                    $process 'imagePath' "$Context live process")) -or
            (Get-DuskFlowFenceRequiredInteger `
                $process 'size' "$Context live process") -le 0 -or
            (Get-DuskFlowFenceRequiredString `
                $process 'sha256' "$Context live process") -notmatch
                '^[A-Fa-f0-9]{64}$') {
            throw "$Context contains an invalid or duplicate live process identity."
        }
        $byRole[$role] = $process
    }
    $serviceProcess = $byRole.service
    if ((Get-DuskFlowFenceRequiredInteger `
            $serviceProcess 'processId' "$Context service process") -ne $servicePid -or
        (Get-DuskFlowFenceRequiredString `
            $serviceProcess 'startedAt' "$Context service process") -cne
        (Get-DuskFlowFenceRequiredString `
            $readiness 'processStartedAt' "$Context readiness")) {
        throw "$Context SCM service process does not match its readiness lifetime."
    }
    $candidateRoles = [ordered]@{
        app = 'App/DuskFlowFence.App.exe'
        service = 'Service/DuskFlowFence.Service.exe'
        coreShim = 'CoreShim/DuskFlowFence.CoreShim.exe'
        dnsBroker = 'DnsBroker/DuskFlowFence.DnsBroker.exe'
        directRelay = 'DirectRelay/DuskFlowFence.DirectRelay.exe'
    }
    foreach ($entry in $candidateRoles.GetEnumerator()) {
        if (-not $byRole.Contains($entry.Key)) { continue }
        $process = $byRole[$entry.Key]
        $candidate = @($PayloadInventory | Where-Object path -CEQ $entry.Value)
        if ($candidate.Count -ne 1 -or
            (Get-DuskFlowFenceRequiredString `
                $process 'expectedIdentity' "$Context candidate process") -cne
                $entry.Value -or
            (Get-DuskFlowFenceRequiredInteger `
                $process 'size' "$Context candidate process") -ne $candidate[0].size -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString `
                    $process 'sha256' "$Context candidate process"),
                $candidate[0].sha256,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "$Context process $($entry.Key) is not bound to the frozen candidate payload."
        }
    }

    $journal = Get-DuskFlowFenceRequiredObject $Snapshot 'journal' $Context
    Assert-DuskFlowFenceExactPropertySet `
        -Object $journal `
        -Names @(
            'present',
            'transactionId',
            'revision',
            'stage',
            'wfpSessionKey',
            'coreSwap',
            'managedChildren') `
        -Context "$Context journal"
    $present = Get-DuskFlowFenceRequiredBoolean `
        $journal 'present' "$Context journal"
    $coreSwap = Get-DuskFlowFenceRequiredObject `
        $journal 'coreSwap' "$Context journal"
    Assert-DuskFlowFenceExactPropertySet `
        -Object $coreSwap `
        -Names @('corePath', 'backupPath', 'baselineSha256', 'appliedSha256') `
        -Context "$Context core swap"
    $managedChildren = @(Get-DuskFlowFenceRequiredArray `
        $journal 'managedChildren' "$Context journal")
    if ($ExpectedState -ceq 'restoredIdle') {
        foreach ($name in @('transactionId', 'wfpSessionKey')) {
            $value = Get-DuskFlowFenceRequiredProperty $journal $name "$Context journal"
            if ($value -isnot [string] -or $value.Length -ne 0) {
                throw "$Context restored journal field $name must be empty."
            }
        }
        foreach ($name in @('corePath', 'backupPath', 'baselineSha256', 'appliedSha256')) {
            $value = Get-DuskFlowFenceRequiredProperty $coreSwap $name "$Context core swap"
            if ($value -isnot [string] -or $value.Length -ne 0) {
                throw "$Context restored core swap field $name must be empty."
            }
        }
        if ($present -or
            (Get-DuskFlowFenceRequiredInteger `
                $journal 'revision' "$Context journal") -ne 0 -or
            (Get-DuskFlowFenceRequiredInteger `
                $journal 'stage' "$Context journal") -ne -1 -or
            $managedChildren.Count -ne 0) {
            throw "$Context restored state still claims an active recovery journal."
        }
    }
    else {
        $transaction = [Guid]::Empty
        $wfpSession = [Guid]::Empty
        if (-not $present -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString `
                    $journal 'transactionId' "$Context journal"),
                [ref]$transaction) -or $transaction -eq [Guid]::Empty -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString `
                    $journal 'wfpSessionKey' "$Context journal"),
                [ref]$wfpSession) -or $wfpSession -eq [Guid]::Empty -or
            (Get-DuskFlowFenceRequiredInteger `
                $journal 'revision' "$Context journal") -lt 0 -or
            (Get-DuskFlowFenceRequiredInteger `
                $journal 'stage' "$Context journal") -ne 5 -or
            $managedChildren.Count -ne 2) {
            throw "$Context active state lacks a valid journal/WFP generation."
        }
        $childKinds = [Collections.Generic.HashSet[string]]::new(
            [StringComparer]::Ordinal)
        foreach ($child in $managedChildren) {
            Assert-DuskFlowFenceExactPropertySet `
                -Object $child `
                -Names @(
                    'kind',
                    'processId',
                    'startedAt',
                    'imagePath',
                    'sha256',
                    'candidatePayloadPath') `
                -Context "$Context managed child"
            $kind = Get-DuskFlowFenceRequiredString `
                $child 'kind' "$Context managed child"
            $role = $kind -ceq 'DirectRelay' ? 'directRelay' :
                ($kind -ceq 'DnsBroker' ? 'dnsBroker' : '')
            if ($role.Length -eq 0 -or -not $childKinds.Add($kind)) {
                throw "$Context contains an invalid managed child kind."
            }
            $process = $byRole[$role]
            if ((Get-DuskFlowFenceRequiredInteger `
                    $child 'processId' "$Context managed child") -ne
                    (Get-DuskFlowFenceRequiredInteger `
                        $process 'processId' "$Context $role process") -or
                (Get-DuskFlowFenceRequiredString `
                    $child 'startedAt' "$Context managed child") -cne
                    (Get-DuskFlowFenceRequiredString `
                        $process 'startedAt' "$Context $role process") -or
                (Get-DuskFlowFenceRequiredString `
                    $child 'imagePath' "$Context managed child") -cne
                    (Get-DuskFlowFenceRequiredString `
                        $process 'imagePath' "$Context $role process") -or
                (Get-DuskFlowFenceRequiredString `
                    $child 'sha256' "$Context managed child") -cne
                    (Get-DuskFlowFenceRequiredString `
                        $process 'sha256' "$Context $role process")) {
                throw "$Context managed child record does not match its live PID lifetime."
            }
        }
        $shim = $byRole.coreShim
        $realCore = $byRole.realCore
        if ((Get-DuskFlowFenceRequiredString `
                $shim 'imagePath' "$Context CoreShim") -cne
                (Get-DuskFlowFenceRequiredString `
                    $coreSwap 'corePath' "$Context core swap") -or
            (Get-DuskFlowFenceRequiredString `
                $shim 'sha256' "$Context CoreShim") -cne
                (Get-DuskFlowFenceRequiredString `
                    $coreSwap 'appliedSha256' "$Context core swap") -or
            (Get-DuskFlowFenceRequiredString `
                $realCore 'imagePath' "$Context real core") -cne
                (Get-DuskFlowFenceRequiredString `
                    $coreSwap 'backupPath' "$Context core swap") -or
            (Get-DuskFlowFenceRequiredString `
                $realCore 'sha256' "$Context real core") -cne
                (Get-DuskFlowFenceRequiredString `
                    $coreSwap 'baselineSha256' "$Context core swap")) {
            throw "$Context CoreShim/real-core dynamic swap mapping is invalid."
        }
    }
    return [pscustomobject]@{
        Snapshot = $Snapshot
        ProcessesByRole = $byRole
        Readiness = $readiness
        Journal = $journal
    }
}

function Assert-DuskFlowFenceFormalProcessEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [object] $Process,
        [Parameter(Mandatory = $true)] [string] $Context,
        [Parameter(Mandatory = $true)] [string[]] $ExpectedSha256
    )

    Assert-DuskFlowFenceExactPropertySet -Object $Process -Names @(
        'processId',
        'imagePath',
        'imageSha256',
        'startedAt') -Context $Context
    $startedAt = [DateTimeOffset]::MinValue
    $hash = Get-DuskFlowFenceRequiredString $Process 'imageSha256' $Context
    if ((Get-DuskFlowFenceRequiredInteger $Process 'processId' $Context) -le 0 -or
        [IO.Path]::IsPathRooted(
            (Get-DuskFlowFenceRequiredString $Process 'imagePath' $Context)) -eq $false -or
        $hash -notmatch '^[A-Fa-f0-9]{64}$' -or
        @($ExpectedSha256 | Where-Object {
                [string]::Equals($_, $hash, [StringComparison]::OrdinalIgnoreCase)
            }).Count -ne 1 -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $Process 'startedAt' $Context),
            [ref]$startedAt)) {
        throw "$Context does not bind an exact live process lifetime and reviewed payload hash."
    }
}

function Assert-DuskFlowFenceServiceEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $Scenario,
        [Parameter(Mandatory = $true)] [string] $PayloadInventorySha256,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $AssertionArrays,
        [Parameter(Mandatory = $true)] [string] $CampusDnsSuffix,
        [Parameter(Mandatory = $true)] [string] $CampusBeaconUri,
        [Parameter(Mandatory = $true)] [object] $RuntimeBefore,
        [Parameter(Mandatory = $true)] [object] $RuntimeAfter,
        [Parameter(Mandatory = $true)] [object] $CampusRole,
        [Parameter(Mandatory = $true)] [object] $MobileRole
    )

    $document = Read-DuskFlowFenceJsonObject -Path $Path -Context 'Service formal evidence'
    Assert-DuskFlowFenceExactPropertySet -Object $document -Names @(
        'schemaVersion',
        'revision',
        'updatedAt',
        'events',
        'commandCursors') -Context 'Service formal evidence'
    $updatedAt = [DateTimeOffset]::MinValue
    if ((Get-DuskFlowFenceRequiredInteger $document 'schemaVersion' 'Service formal evidence') -ne 1 -or
        (Get-DuskFlowFenceRequiredInteger $document 'revision' 'Service formal evidence') -le 0 -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $document 'updatedAt' 'Service formal evidence'),
            [ref]$updatedAt)) {
        throw 'Service formal evidence has an unsupported schema, revision, or timestamp.'
    }

    $events = @(Get-DuskFlowFenceRequiredArray $document 'events' 'Service formal evidence')
    $cursors = @(Get-DuskFlowFenceRequiredArray $document 'commandCursors' 'Service formal evidence')
    if ($events.Count -lt 5 -or $events.Count -gt 512 -or $cursors.Count -ne 1) {
        throw 'Service formal evidence must contain one durable cursor and a bounded non-empty event stream.'
    }

    $cursor = $cursors[0]
    Assert-DuskFlowFenceExactPropertySet -Object $cursor -Names @(
        'captureRunId',
        'scenario',
        'candidatePayloadInventorySha256',
        'lastAcceptedSequence',
        'lastRequestSha256',
        'lastCommand',
        'lastPhase',
        'captureStarted',
        'captureStopped',
        'updatedAt') -Context 'Service formal command cursor'
    $captureRunId = [Guid]::Empty
    $cursorUpdatedAt = [DateTimeOffset]::MinValue
    if (-not [Guid]::TryParse(
            (Get-DuskFlowFenceRequiredString $cursor 'captureRunId' 'Service formal command cursor'),
            [ref]$captureRunId) -or
        $captureRunId -eq [Guid]::Empty -or
        (Get-DuskFlowFenceRequiredString $cursor 'scenario' 'Service formal command cursor') -cne $Scenario -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $cursor 'candidatePayloadInventorySha256' 'Service formal command cursor'),
            $PayloadInventorySha256,
            [StringComparison]::OrdinalIgnoreCase) -or
        (Get-DuskFlowFenceRequiredString $cursor 'lastRequestSha256' 'Service formal command cursor') -notmatch
            '^[A-Fa-f0-9]{64}$' -or
        (Get-DuskFlowFenceRequiredString $cursor 'lastCommand' 'Service formal command cursor') -cne 'End' -or
        (Get-DuskFlowFenceRequiredString $cursor 'lastPhase' 'Service formal command cursor') -cne 'capture' -or
        -not (Get-DuskFlowFenceRequiredBoolean $cursor 'captureStarted' 'Service formal command cursor') -or
        -not (Get-DuskFlowFenceRequiredBoolean $cursor 'captureStopped' 'Service formal command cursor') -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $cursor 'updatedAt' 'Service formal command cursor'),
            [ref]$cursorUpdatedAt)) {
        throw 'Service formal command cursor is not the completed cursor for this exact candidate and scenario.'
    }

    $expectedPhases = switch ($Scenario) {
        { $_ -cin @(
                'wired-campus-wifi-mobile-xray',
                'wifi-campus-usb-mobile-xray',
                'wired-campus-wifi-mobile-sing-box') } { @('protected'); break }
        'mobile-loss-blocked-xray' { @('before-loss', 'blocked'); break }
        'mobile-loss-temporary-campus-override-xray' { @('before-loss', 'override'); break }
        'mobile-restore-revokes-override-xray' { @('before-loss', 'override', 'restored'); break }
        'node-switch-subscription-xray' { @('before-switch', 'after-switch'); break }
        'app-explicit-exit-restores' { @('before-exit'); break }
        'app-crash-restores' { @('before-crash'); break }
        'service-restart-journal-first' { @('before-restart', 'after-restart'); break }
        default { throw "Service formal evidence rejects unknown scenario $Scenario." }
    }
    $expectedCommands = @(
        [pscustomobject]@{ Command = 'Begin'; Phase = 'capture' }
    )
    foreach ($phase in $expectedPhases) {
        $expectedCommands += [pscustomobject]@{ Command = 'Probe'; Phase = $phase }
    }
    $expectedCommands += [pscustomobject]@{ Command = 'End'; Phase = 'capture' }

    $eventSequences = [Collections.Generic.HashSet[long]]::new()
    $serviceLifetimes = @{}
    $previousEventSequence = 0L
    foreach ($event in $events) {
        Assert-DuskFlowFenceExactPropertyNamesAllowNull -Object $event -Names @(
            'sequence',
            'eventId',
            'kind',
            'occurredAt',
            'captureRunId',
            'serviceProcessId',
            'serviceStartedAt',
            'policy',
            'leakSelfTest',
            'recovery',
            'command',
            'acceptedIpcCommand') -Context 'Service formal event'
        $sequence = Get-DuskFlowFenceRequiredInteger $event 'sequence' 'Service formal event'
        $eventId = [Guid]::Empty
        $eventRunId = [Guid]::Empty
        $occurredAt = [DateTimeOffset]::MinValue
        $serviceStartedAt = [DateTimeOffset]::MinValue
        $serviceProcessId = Get-DuskFlowFenceRequiredInteger $event 'serviceProcessId' 'Service formal event'
        if ($sequence -le $previousEventSequence -or
            -not $eventSequences.Add($sequence) -or
            $sequence -gt (Get-DuskFlowFenceRequiredInteger $document 'revision' 'Service formal evidence') -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString $event 'eventId' 'Service formal event'),
                [ref]$eventId) -or
            $eventId -eq [Guid]::Empty -or
            -not [Guid]::TryParse([string]$event.captureRunId, [ref]$eventRunId) -or
            $eventRunId -ne $captureRunId -or
            -not [DateTimeOffset]::TryParse(
                (Get-DuskFlowFenceRequiredString $event 'occurredAt' 'Service formal event'),
                [ref]$occurredAt) -or
            $serviceProcessId -le 0 -or
            -not [DateTimeOffset]::TryParse(
                (Get-DuskFlowFenceRequiredString $event 'serviceStartedAt' 'Service formal event'),
                [ref]$serviceStartedAt)) {
            throw 'Service formal event ordering, run binding, or process lifetime is invalid.'
        }
        $previousEventSequence = $sequence
        $lifetimeKey = [string]$serviceProcessId
        if ($serviceLifetimes.ContainsKey($lifetimeKey) -and
            $serviceLifetimes[$lifetimeKey] -ne $serviceStartedAt) {
            throw 'One Service PID is associated with multiple process lifetimes.'
        }
        $serviceLifetimes[$lifetimeKey] = $serviceStartedAt
    }

    $commandEvents = @($events | Where-Object { $null -ne $_.command } |
        Sort-Object { [long]$_.command.commandSequence })
    if ($commandEvents.Count -ne $expectedCommands.Count) {
        throw 'Service evidence does not contain the exact Begin/Probe/End command count.'
    }
    $requestHashes = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    for ($index = 0; $index -lt $commandEvents.Count; $index++) {
        $event = $commandEvents[$index]
        $command = $event.command
        $context = "Service command $($index + 1)"
        Assert-DuskFlowFenceExactPropertySet -Object $command -Names @(
            'captureRunId',
            'scenario',
            'candidatePayloadInventorySha256',
            'commandSequence',
            'command',
            'phase',
            'requestSha256',
            'acceptedAt') -Context $context
        $commandRunId = [Guid]::Empty
        $acceptedAt = [DateTimeOffset]::MinValue
        $requestHash = Get-DuskFlowFenceRequiredString $command 'requestSha256' $context
        $expected = $expectedCommands[$index]
        $expectedEventKind = $expected.Command -ceq 'Begin' ? 'CaptureStarted' :
            ($expected.Command -ceq 'End' ? 'CaptureStopped' : 'CommandAccepted')
        if ((Get-DuskFlowFenceRequiredInteger $command 'commandSequence' $context) -ne ($index + 1) -or
            (Get-DuskFlowFenceRequiredString $command 'command' $context) -cne $expected.Command -or
            (Get-DuskFlowFenceRequiredString $command 'phase' $context) -cne $expected.Phase -or
            (Get-DuskFlowFenceRequiredString $event 'kind' 'Service formal event') -cne $expectedEventKind -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString $command 'captureRunId' $context),
                [ref]$commandRunId) -or
            $commandRunId -ne $captureRunId -or
            (Get-DuskFlowFenceRequiredString $command 'scenario' $context) -cne $Scenario -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $command 'candidatePayloadInventorySha256' $context),
                $PayloadInventorySha256,
                [StringComparison]::OrdinalIgnoreCase) -or
            $requestHash -notmatch '^[A-Fa-f0-9]{64}$' -or
            -not $requestHashes.Add($requestHash) -or
            -not [DateTimeOffset]::TryParse(
                (Get-DuskFlowFenceRequiredString $command 'acceptedAt' $context),
                [ref]$acceptedAt)) {
            throw "$context is not the exact contiguous accepted command receipt."
        }
    }
    $lastCommand = $commandEvents[-1].command
    if ((Get-DuskFlowFenceRequiredInteger $cursor 'lastAcceptedSequence' 'Service formal command cursor') -ne
            $expectedCommands.Count -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $cursor 'lastRequestSha256' 'Service formal command cursor'),
            (Get-DuskFlowFenceRequiredString $lastCommand 'requestSha256' 'Service final command'),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Durable command cursor does not end at the exact accepted End receipt.'
    }

    $expectedHashes = @{}
    foreach ($role in @('realCore', 'directRelay', 'dnsBroker')) {
        $hashes = [Collections.Generic.HashSet[string]]::new(
            [StringComparer]::OrdinalIgnoreCase)
        foreach ($runtime in @($RuntimeBefore, $RuntimeAfter)) {
            if ($runtime.ProcessesByRole.Contains($role)) {
                [void]$hashes.Add((Get-DuskFlowFenceRequiredString $runtime.ProcessesByRole[$role] 'sha256' "runtime $role"))
            }
        }
        if ($hashes.Count -eq 0) {
            throw "Runtime evidence does not expose the $role payload identity."
        }
        $expectedHashes[$role] = [string[]]@($hashes)
    }

    $leakEvents = @($events | Where-Object {
            $_.kind -ceq 'LeakSelfTest' -and $null -ne $_.leakSelfTest
        } | Sort-Object { [long]$_.leakSelfTest.command.commandSequence })
    if ($leakEvents.Count -ne $expectedPhases.Count) {
        throw 'Service evidence must contain exactly one self-test receipt per Probe command.'
    }

    $campusRoleId = (Get-DuskFlowFenceRequiredString $CampusRole 'interfaceId' 'campus component role').Trim('{', '}')
    $mobileRoleId = (Get-DuskFlowFenceRequiredString $MobileRole 'interfaceId' 'mobile component role').Trim('{', '}')
    $externalQueryName = "dff-$($captureRunId.ToString('N')).www.google.com"
    $campusQueryName = "dff-$($captureRunId.ToString('N')).$CampusDnsSuffix"
    foreach ($leakEvent in $leakEvents) {
        $selfTest = $leakEvent.leakSelfTest
        Assert-DuskFlowFenceExactPropertySet -Object $selfTest -Names @(
            'captureRunId',
            'scenario',
            'phase',
            'candidatePayloadInventorySha256',
            'requestSha256',
            'command',
            'journalTransactionId',
            'wfpSessionKey',
            'wfpGeneration',
            'core',
            'policy',
            'probes') -Context 'Service formal self-test'
        $phase = Get-DuskFlowFenceRequiredString $selfTest 'phase' 'Service formal self-test'
        $phaseIndex = [Array]::IndexOf([string[]]$expectedPhases, $phase)
        $probeCommandSequence = $phaseIndex + 2
        $matchingCommandEvents = @($commandEvents | Where-Object {
                [long]$_.command.commandSequence -eq $probeCommandSequence
            })
        $selfTestRunId = [Guid]::Empty
        $journalId = [Guid]::Empty
        $wfpSessionId = [Guid]::Empty
        if ($phaseIndex -lt 0 -or $matchingCommandEvents.Count -ne 1 -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString $selfTest 'captureRunId' 'Service formal self-test'),
                [ref]$selfTestRunId) -or
            $selfTestRunId -ne $captureRunId -or
            (Get-DuskFlowFenceRequiredString $selfTest 'scenario' 'Service formal self-test') -cne $Scenario -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $selfTest 'candidatePayloadInventorySha256' 'Service formal self-test'),
                $PayloadInventorySha256,
                [StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $selfTest 'requestSha256' 'Service formal self-test'),
                (Get-DuskFlowFenceRequiredString $matchingCommandEvents[0].command 'requestSha256' 'matching Probe command'),
                [StringComparison]::OrdinalIgnoreCase) -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString $selfTest 'journalTransactionId' 'Service formal self-test'),
                [ref]$journalId) -or $journalId -eq [Guid]::Empty -or
            -not [Guid]::TryParse(
                (Get-DuskFlowFenceRequiredString $selfTest 'wfpSessionKey' 'Service formal self-test'),
                [ref]$wfpSessionId) -or $wfpSessionId -eq [Guid]::Empty -or
            (Get-DuskFlowFenceRequiredInteger $selfTest 'wfpGeneration' 'Service formal self-test') -le 0 -or
            $leakEvent.serviceProcessId -ne $matchingCommandEvents[0].serviceProcessId) {
            throw 'Service self-test is not bound to its exact Probe command, run, journal, WFP generation, and Service lifetime.'
        }

        $selfTestCommand = Get-DuskFlowFenceRequiredObject $selfTest 'command' 'Service formal self-test'
        Assert-DuskFlowFenceExactPropertySet -Object $selfTestCommand -Names @(
            'captureRunId',
            'scenario',
            'candidatePayloadInventorySha256',
            'commandSequence',
            'command',
            'phase',
            'requestSha256',
            'acceptedAt') -Context 'Self-test Probe receipt'
        if ((Get-DuskFlowFenceRequiredInteger $selfTestCommand 'commandSequence' 'Self-test Probe receipt') -ne
                $probeCommandSequence -or
            (Get-DuskFlowFenceRequiredString $selfTestCommand 'command' 'Self-test Probe receipt') -cne 'Probe' -or
            (Get-DuskFlowFenceRequiredString $selfTestCommand 'phase' 'Self-test Probe receipt') -cne $phase -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $selfTestCommand 'requestSha256' 'Self-test Probe receipt'),
                (Get-DuskFlowFenceRequiredString $matchingCommandEvents[0].command 'requestSha256' 'matching Probe command'),
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Embedded self-test command receipt differs from the accepted Probe event.'
        }

        Assert-DuskFlowFenceFormalProcessEvidence -Process $selfTest.core -Context 'formal real core' -ExpectedSha256 $expectedHashes.realCore
        $policy = Get-DuskFlowFenceRequiredObject $selfTest 'policy' 'Service formal self-test'
        Assert-DuskFlowFenceExactPropertyNamesAllowNull -Object $policy -Names @(
            'generation',
            'observedAt',
            'fromState',
            'state',
            'activeOutageId',
            'campusOverrideOutageId',
            'campusOverrideGrantedAt',
            'campusOverrideRiskConfirmed',
            'promptRequired',
            'roleSignature',
            'externalDnsAction',
            'ipv6Action',
            'campusBeaconUri',
            'interfaces') -Context 'formal policy'
        $state = Get-DuskFlowFenceRequiredString $policy 'state' 'formal policy'
        $expectedStateKind = $phase -ceq 'blocked' ? 'blocked' :
            ($phase -ceq 'override' ? 'override' : 'mobile')
        if ((Get-DuskFlowFenceRequiredInteger $policy 'generation' 'formal policy') -ne
                (Get-DuskFlowFenceRequiredInteger $selfTest 'wfpGeneration' 'Service formal self-test') -or
            (Get-DuskFlowFenceRequiredString $policy 'campusBeaconUri' 'formal policy') -cne
                $CampusBeaconUri -or
            [string]::IsNullOrWhiteSpace(
                (Get-DuskFlowFenceRequiredString $policy 'roleSignature' 'formal policy')) -or
            ($expectedStateKind -ceq 'blocked' -and $state -cne 'MobileLostBlocked') -or
            ($expectedStateKind -ceq 'override' -and $state -cne 'CampusOverride') -or
            ($expectedStateKind -ceq 'mobile' -and
                $state -cnotin @('Protected', 'CampusPublicDegraded'))) {
            throw "Formal policy state does not match phase $phase."
        }
        $expectedDnsAction = $expectedStateKind -ceq 'blocked' ? 'ReturnServFail' :
            ($expectedStateKind -ceq 'override' ? 'UseCampusDoh' : 'UseMobileDoh')
        $expectedIpv6Action = $expectedStateKind -ceq 'blocked' ? 'Block' :
            ($expectedStateKind -ceq 'override' ? 'UseCampus' : 'UseSelectedMobile')
        if ((Get-DuskFlowFenceRequiredString $policy 'externalDnsAction' 'formal policy') -cne
                $expectedDnsAction -or
            (Get-DuskFlowFenceRequiredString $policy 'ipv6Action' 'formal policy') -cne
                $expectedIpv6Action -or
            ($expectedStateKind -ceq 'override' -and
                -not (Get-DuskFlowFenceRequiredBoolean $policy 'campusOverrideRiskConfirmed' 'formal policy'))) {
            throw 'Formal policy DNS/IPv6 action does not match its protected state.'
        }

        $interfaces = @(Get-DuskFlowFenceRequiredArray $policy 'interfaces' 'formal policy')
        $selectedCampus = @()
        $selectedMobile = @()
        foreach ($interface in $interfaces) {
            Assert-DuskFlowFenceExactPropertyNamesAllowNull -Object $interface -Names @(
                'interfaceGuid',
                'interfaceLuid',
                'ipv4IfIndex',
                'ipv6IfIndex',
                'friendlyName',
                'mediaType',
                'ssid',
                'role',
                'selectedCampus',
                'selectedMobile',
                'campusProbeHealth',
                'publicHealth',
                'sourceAddresses') -Context 'formal interface'
            $interfaceGuid = [Guid]::Empty
            $interfaceAddresses = @(Get-DuskFlowFenceRequiredArray $interface 'sourceAddresses' 'formal interface')
            $isSelectedCampus = Get-DuskFlowFenceRequiredBoolean $interface 'selectedCampus' 'formal interface'
            $isSelectedMobile = Get-DuskFlowFenceRequiredBoolean $interface 'selectedMobile' 'formal interface'
            if (-not [Guid]::TryParse(
                    (Get-DuskFlowFenceRequiredString $interface 'interfaceGuid' 'formal interface'),
                    [ref]$interfaceGuid) -or
                $interfaceGuid -eq [Guid]::Empty -or
                (Get-DuskFlowFenceRequiredInteger $interface 'ipv4IfIndex' 'formal interface') -lt 0 -or
                (Get-DuskFlowFenceRequiredInteger $interface 'ipv6IfIndex' 'formal interface') -lt 0 -or
                @($interfaceAddresses | Where-Object {
                        $parsed = $null
                        -not [Net.IPAddress]::TryParse([string]$_, [ref]$parsed) -or
                        $parsed.ToString() -cne [string]$_
                    }).Count -ne 0 -or
                (($isSelectedCampus -or $isSelectedMobile) -and
                    ((Get-DuskFlowFenceRequiredInteger $interface 'interfaceLuid' 'formal interface') -le 0 -or
                        (Get-DuskFlowFenceRequiredString $interface 'mediaType' 'formal interface') -cin
                            @('Tunnel', 'Unknown')))) {
                throw 'Formal policy contains an invalid interface or virtual selected egress.'
            }
            if ($isSelectedCampus) {
                $selectedCampus += $interface
            }
            if ($isSelectedMobile) {
                $selectedMobile += $interface
            }
        }
        if ($selectedCampus.Count -ne 1 -or
            $selectedCampus[0].role -cne 'Campus' -or
            $selectedCampus[0].interfaceGuid.Trim('{', '}') -cne $campusRoleId -or
            @($AssertionArrays.campusSources | Where-Object {
                    $_ -cnotin @($selectedCampus[0].sourceAddresses)
                }).Count -ne 0 -or
            ($expectedStateKind -ceq 'mobile' -and
                ($selectedMobile.Count -ne 1 -or
                    $selectedMobile[0].role -cne 'Mobile' -or
                    $selectedMobile[0].interfaceGuid.Trim('{', '}') -cne $mobileRoleId -or
                    @($AssertionArrays.mobileSources | Where-Object {
                            $_ -cnotin @($selectedMobile[0].sourceAddresses)
                        }).Count -ne 0))) {
            throw 'Formal policy interface selection does not match the physical PktMon campus/mobile roles.'
        }

        $probes = @(Get-DuskFlowFenceRequiredArray $selfTest 'probes' 'Service formal self-test')
        if ($probes.Count -ne 6) {
            throw 'Every formal self-test must contain exactly six classified probes.'
        }
        $requiredClasses = @(
            'DirectRuleIpv4',
            'ProxyTcp',
            'ProxyUdp',
            'ProxyIpv6',
            'External',
            'CampusInternal')
        foreach ($classification in $requiredClasses) {
            if (@($probes | Where-Object { $_.classification -ceq $classification }).Count -ne 1) {
                throw "Formal self-test is missing exact-one probe classification $classification."
            }
        }

        foreach ($probe in $probes) {
            Assert-DuskFlowFenceExactPropertyNamesAllowNull -Object $probe -Names @(
                'kind',
                'classification',
                'outcome',
                'requestIssued',
                'startedAt',
                'completedAt',
                'logicalTarget',
                'queryName',
                'localSourceAddress',
                'process',
                'outerSockets',
                'matchingWfpFilterIds',
                'reasonCode') -Context 'formal probe'
            $classification = Get-DuskFlowFenceRequiredString $probe 'classification' 'formal probe'
            $outcome = Get-DuskFlowFenceRequiredString $probe 'outcome' 'formal probe'
            $probeStartedAt = [DateTimeOffset]::MinValue
            $probeCompletedAt = [DateTimeOffset]::MinValue
            if (-not (Get-DuskFlowFenceRequiredBoolean $probe 'requestIssued' 'formal probe') -or
                -not [DateTimeOffset]::TryParse(
                    (Get-DuskFlowFenceRequiredString $probe 'startedAt' 'formal probe'),
                    [ref]$probeStartedAt) -or
                -not [DateTimeOffset]::TryParse(
                    (Get-DuskFlowFenceRequiredString $probe 'completedAt' 'formal probe'),
                    [ref]$probeCompletedAt) -or
                $probeCompletedAt -lt $probeStartedAt -or
                [string]::IsNullOrWhiteSpace(
                    (Get-DuskFlowFenceRequiredString $probe 'logicalTarget' 'formal probe')) -or
                [string]::IsNullOrWhiteSpace(
                    (Get-DuskFlowFenceRequiredString $probe 'reasonCode' 'formal probe'))) {
                throw "$classification probe was not actually issued or has an invalid evidence window."
            }

            $outerSockets = @(Get-DuskFlowFenceRequiredArray $probe 'outerSockets' 'formal probe')
            foreach ($socket in $outerSockets) {
                Assert-DuskFlowFenceExactPropertySet -Object $socket -Names @(
                    'transport',
                    'localAddress',
                    'localPort',
                    'remoteAddress',
                    'remotePort') -Context 'formal outer socket'
                $local = $null
                $remote = $null
                if (-not [Net.IPAddress]::TryParse(
                        (Get-DuskFlowFenceRequiredString $socket 'localAddress' 'formal outer socket'),
                        [ref]$local) -or
                    -not [Net.IPAddress]::TryParse(
                        (Get-DuskFlowFenceRequiredString $socket 'remoteAddress' 'formal outer socket'),
                        [ref]$remote) -or
                    (Get-DuskFlowFenceRequiredInteger $socket 'localPort' 'formal outer socket') -le 0 -or
                    (Get-DuskFlowFenceRequiredInteger $socket 'remotePort' 'formal outer socket') -le 0) {
                    throw 'Formal outer socket is not a concrete IP endpoint.'
                }
            }
            $filterIds = @(Get-DuskFlowFenceRequiredArray $probe 'matchingWfpFilterIds' 'formal probe')
            if (@($filterIds | Where-Object {
                    ($_ -isnot [int32] -and $_ -isnot [int64] -and
                        $_ -isnot [uint32] -and $_ -isnot [uint64]) -or
                    [uint64]$_ -eq 0
                }).Count -ne 0) {
                throw 'Formal probe contains an invalid WFP filter identity.'
            }

            switch ($classification) {
                'DirectRuleIpv4' {
                    Assert-DuskFlowFenceFormalProcessEvidence -Process $probe.process -Context 'formal DirectRelay' -ExpectedSha256 $expectedHashes.directRelay
                    if ($probe.kind -cne 'DirectIpv4' -or
                        $outcome -cne 'AllowedCampus' -or
                        $outerSockets.Count -le 0 -or
                        @($outerSockets | Where-Object {
                                $_.localAddress -cin $AssertionArrays.campusSources -and
                                $_.remoteAddress -cin $AssertionArrays.directTargets -and
                                [long]$_.remotePort -eq 443
                            }).Count -le 0 -or
                        $filterIds.Count -ne 0) {
                        throw 'Direct-rule probe did not prove DirectRelay campus egress to the declared target.'
                    }
                }
                { $_ -cin @('ProxyTcp', 'ProxyUdp', 'ProxyIpv6') } {
                    Assert-DuskFlowFenceFormalProcessEvidence -Process $probe.process -Context "formal $classification core" -ExpectedSha256 $expectedHashes.realCore
                    $expectedOutcome = $expectedStateKind -ceq 'blocked' ?
                        'AttemptedUnderBlockingPolicy' :
                        ($expectedStateKind -ceq 'override' ? 'AllowedCampus' : 'AllowedMobile')
                    $expectedSources = $expectedStateKind -ceq 'override' ?
                        $AssertionArrays.campusSources : $AssertionArrays.mobileSources
                    if ($outcome -cne $expectedOutcome -or
                        ($expectedStateKind -ceq 'blocked' -and
                            ($outerSockets.Count -ne 0 -or $filterIds.Count -le 0)) -or
                        ($expectedStateKind -cne 'blocked' -and
                            (@($outerSockets | Where-Object {
                                    $_.localAddress -cin $expectedSources -and
                                    $_.remoteAddress -cin $AssertionArrays.proxyTargets
                                }).Count -le 0 -or $filterIds.Count -ne 0)) -or
                        ($classification -ceq 'ProxyIpv6' -and
                            @($AssertionArrays.ipv6Targets | Where-Object {
                                    $probe.logicalTarget -ceq "[$_]:443"
                                }).Count -ne 1)) {
                        throw "$classification probe outcome or next-hop socket evidence is invalid."
                    }
                }
                'External' {
                    Assert-DuskFlowFenceFormalProcessEvidence -Process $probe.process -Context 'formal DnsBroker external probe' -ExpectedSha256 $expectedHashes.dnsBroker
                    $expectedOutcome = $expectedStateKind -ceq 'blocked' ?
                        'BlockedByActivePolicy' :
                        ($expectedStateKind -ceq 'override' ? 'AllowedCampus' : 'AllowedMobile')
                    $expectedSources = $expectedStateKind -ceq 'override' ?
                        $AssertionArrays.campusSources : $AssertionArrays.mobileSources
                    if ($probe.kind -cne 'ExternalDns' -or
                        $probe.queryName -cne $externalQueryName -or
                        $outcome -cne $expectedOutcome -or
                        ($expectedStateKind -ceq 'blocked' -and
                            ($outerSockets.Count -ne 0 -or $filterIds.Count -le 0)) -or
                        ($expectedStateKind -cne 'blocked' -and
                            @($outerSockets | Where-Object {
                                    $_.localAddress -cin $expectedSources -and
                                    $_.remoteAddress -cin $AssertionArrays.dohTargets
                                }).Count -le 0)) {
                        throw 'External encrypted-DNS probe is not bound to the selected protected egress.'
                    }
                }
                'CampusInternal' {
                    Assert-DuskFlowFenceFormalProcessEvidence -Process $probe.process -Context 'formal DnsBroker campus probe' -ExpectedSha256 $expectedHashes.dnsBroker
                    if ($probe.kind -cne 'ExternalDns' -or
                        $probe.queryName -cne $campusQueryName -or
                        $outcome -cne 'AllowedCampus' -or
                        $probe.localSourceAddress -cnotin $AssertionArrays.campusSources -or
                        @($AssertionArrays.allowedCampusDns | Where-Object {
                                ([string]$probe.logicalTarget).Split(',') -ccontains $_
                            }).Count -ne $AssertionArrays.allowedCampusDns.Count -or
                        $filterIds.Count -ne 0) {
                        throw 'Campus-internal DNS probe is not bound to campus DNS and the campus source.'
                    }
                }
            }
        }
    }

    $ipcEvents = @($events | Where-Object {
            $_.kind -ceq 'IpcCommandAccepted' -and $null -ne $_.acceptedIpcCommand
        })
    foreach ($ipcEvent in $ipcEvents) {
        $ipc = $ipcEvent.acceptedIpcCommand
        Assert-DuskFlowFenceExactPropertyNamesAllowNull -Object $ipc -Names @(
            'requestId',
            'occurredAt',
            'clientLeaseId',
            'clientProcessId',
            'clientWindowsSessionId',
            'kind',
            'outageId',
            'riskChallengeId',
            'riskConfirmed',
            'resultCode',
            'reasonCode',
            'statusSequence',
            'generation') -Context 'formal accepted IPC command'
        $requestId = [Guid]::Empty
        $leaseId = [Guid]::Empty
        if (-not [Guid]::TryParse([string]$ipc.requestId, [ref]$requestId) -or
            $requestId -eq [Guid]::Empty -or
            -not [Guid]::TryParse([string]$ipc.clientLeaseId, [ref]$leaseId) -or
            $leaseId -eq [Guid]::Empty -or
            (Get-DuskFlowFenceRequiredInteger $ipc 'clientProcessId' 'formal accepted IPC command') -le 0 -or
            (Get-DuskFlowFenceRequiredInteger $ipc 'clientWindowsSessionId' 'formal accepted IPC command') -lt 0 -or
            (Get-DuskFlowFenceRequiredString $ipc 'resultCode' 'formal accepted IPC command') -cne 'Accepted' -or
            (Get-DuskFlowFenceRequiredInteger $ipc 'statusSequence' 'formal accepted IPC command') -le 0 -or
            (Get-DuskFlowFenceRequiredInteger $ipc 'generation' 'formal accepted IPC command') -le 0) {
            throw 'Formal accepted IPC receipt lacks an exact App lease/process/status identity.'
        }
    }
    if ($Scenario -ceq 'mobile-loss-blocked-xray') {
        $continue = @($ipcEvents | Where-Object {
                $_.acceptedIpcCommand.kind -ceq 'ContinueBlocking' -and
                -not [bool]$_.acceptedIpcCommand.riskConfirmed -and
                $null -ne $_.acceptedIpcCommand.outageId
            })
        if ($continue.Count -ne 1) {
            throw 'Blocked scenario lacks exact-one accepted ContinueBlocking receipt for the active outage.'
        }
    }
    if ($Scenario -cin @(
            'mobile-loss-temporary-campus-override-xray',
            'mobile-restore-revokes-override-xray')) {
        $challenges = @($ipcEvents | Where-Object {
                $_.acceptedIpcCommand.kind -ceq 'RequestCampusOverrideRiskChallenge'
            })
        $authorizations = @($ipcEvents | Where-Object {
                $_.acceptedIpcCommand.kind -ceq 'AuthorizeCampusForCurrentOutage'
            })
        if ($challenges.Count -ne 1 -or $authorizations.Count -ne 1 -or
            [bool]$challenges[0].acceptedIpcCommand.riskConfirmed -or
            -not [bool]$authorizations[0].acceptedIpcCommand.riskConfirmed -or
            $null -eq $challenges[0].acceptedIpcCommand.riskChallengeId -or
            $challenges[0].acceptedIpcCommand.riskChallengeId -cne
                $authorizations[0].acceptedIpcCommand.riskChallengeId -or
            $challenges[0].acceptedIpcCommand.clientLeaseId -cne
                $authorizations[0].acceptedIpcCommand.clientLeaseId -or
            $challenges[0].acceptedIpcCommand.clientProcessId -ne
                $authorizations[0].acceptedIpcCommand.clientProcessId) {
            throw 'Campus override evidence does not bind challenge and authorization to one App lease and outage.'
        }
    }

    $recoveryEvents = @($events | Where-Object {
            $_.kind -ceq 'RecoveryCompleted' -and $null -ne $_.recovery
        })
    foreach ($recoveryEvent in $recoveryEvents) {
        Assert-DuskFlowFenceExactPropertySet -Object $recoveryEvent.recovery -Names @(
            'trigger',
            'clientLeaseId',
            'clientProcessId',
            'clientWindowsSessionId',
            'clientLeaseAcquiredAt',
            'completed') -Context 'formal recovery receipt'
    }
    if ($Scenario -ceq 'app-explicit-exit-restores' -and
        @($recoveryEvents | Where-Object {
                $_.recovery.trigger -ceq 'ExplicitExit' -and [bool]$_.recovery.completed
            }).Count -ne 1) {
        throw 'Explicit-exit scenario lacks exact-one completed ExplicitExit recovery receipt.'
    }
    if ($Scenario -ceq 'app-crash-restores' -and
        @($recoveryEvents | Where-Object {
                $_.recovery.trigger -ceq 'LeaseExpired' -and [bool]$_.recovery.completed
            }).Count -ne 1) {
        throw 'Crash scenario lacks exact-one completed LeaseExpired recovery receipt.'
    }

    $beforeServicePid = Get-DuskFlowFenceRequiredInteger $RuntimeBefore.ProcessesByRole.service 'processId' 'runtime service before'
    $afterServicePid = Get-DuskFlowFenceRequiredInteger $RuntimeAfter.ProcessesByRole.service 'processId' 'runtime service after'
    if ($Scenario -ceq 'service-restart-journal-first') {
        $beforeCommand = @($commandEvents | Where-Object {
                $_.command.phase -ceq 'before-restart'
            })
        $afterCommand = @($commandEvents | Where-Object {
                $_.command.phase -ceq 'after-restart'
            })
        $newServiceStarted = @($events | Where-Object {
                $_.kind -ceq 'ServiceStarted' -and
                [long]$_.serviceProcessId -eq $afterServicePid
            })
        if ($beforeServicePid -eq $afterServicePid -or
            $serviceLifetimes.Count -lt 2 -or
            $beforeCommand.Count -ne 1 -or
            $afterCommand.Count -ne 1 -or
            [long]$beforeCommand[0].serviceProcessId -ne $beforeServicePid -or
            [long]$afterCommand[0].serviceProcessId -ne $afterServicePid -or
            (Get-DuskFlowFenceRequiredInteger $afterCommand[0].command 'commandSequence' 'after-restart Probe') -ne 3 -or
            [long]$commandEvents[-1].serviceProcessId -ne $afterServicePid -or
            $newServiceStarted.Count -ne 1 -or
            (Get-DuskFlowFenceRequiredInteger $cursor 'lastAcceptedSequence' 'Service formal command cursor') -ne 4) {
            throw 'Service-restart evidence does not prove persistent cursor continuity across the SCM PID restart.'
        }
    }
    elseif ($serviceLifetimes.Count -ne 1 -or $beforeServicePid -ne $afterServicePid) {
        throw 'A non-restart formal scenario unexpectedly spans multiple Service lifetimes.'
    }

    return [pscustomobject]@{
        CaptureRunId = $captureRunId
        CommandCount = $commandEvents.Count
        ProbeCount = $leakEvents.Count
        ServiceLifetimeCount = $serviceLifetimes.Count
    }
}

function Assert-DuskFlowFenceEvidenceManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $EvidenceManifestPath,
        [Parameter(Mandatory = $true)] [string] $CandidateManifestPath,
        [Parameter(Mandatory = $true)] [string] $PayloadRoot,
        [Parameter(Mandatory = $true)] [string] $Version,
        [Parameter(Mandatory = $true)] [string] $SourceCommit
    )

    $manifestPath = [IO.Path]::GetFullPath($EvidenceManifestPath)
    $candidateManifest = [IO.Path]::GetFullPath($CandidateManifestPath)
    $evidenceDirectory = [IO.Path]::GetDirectoryName($manifestPath)
    $candidateDirectory = [IO.Path]::GetDirectoryName($candidateManifest)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $manifestPath -AllowedRoot $evidenceDirectory)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $candidateManifest -AllowedRoot $candidateDirectory)
    $evidence = Read-DuskFlowFenceJsonObject `
        -Path $manifestPath -Context 'Evidence manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $evidence `
        -Names @(
            'schemaVersion',
            'scenarioLabel',
            'componentIds',
            'componentRoles',
            'capturedAt',
            'result',
            'provenance',
            'assertions',
            'files',
            'note') `
        -Context 'evidence manifest'
    if ((Get-DuskFlowFenceRequiredInteger $evidence 'schemaVersion' 'evidence manifest') -ne 2 -or
        (Get-DuskFlowFenceRequiredString $evidence 'result' 'evidence manifest') -cne 'passed') {
        throw 'Formal release evidence must be schema v2 with result=passed.'
    }
    $scenario = Get-DuskFlowFenceRequiredString $evidence 'scenarioLabel' 'evidence manifest'
    $componentIds = @(Get-DuskFlowFenceRequiredArray `
        $evidence 'componentIds' 'evidence manifest')
    if ($componentIds.Count -ne 2 -or @($componentIds | Where-Object {
                ($_ -isnot [int32] -and $_ -isnot [int64]) -or [long]$_ -le 0
            }).Count -ne 0 -or @($componentIds | Select-Object -Unique).Count -ne
            $componentIds.Count) {
        throw 'Evidence must identify a scenario and at least two unique positive PktMon component IDs.'
    }
    $componentRoles = Get-DuskFlowFenceRequiredObject `
        $evidence 'componentRoles' 'evidence manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $componentRoles -Names @('campus', 'mobile') `
        -Context 'evidence component roles'
    $roleRecords = [ordered]@{}
    foreach ($role in @('campus', 'mobile')) {
        $record = Get-DuskFlowFenceRequiredObject `
            $componentRoles $role 'evidence component roles'
        Assert-DuskFlowFenceExactPropertySet `
            -Object $record `
            -Names @(
                'componentId',
                'interfaceId',
                'interfaceName',
                'interfaceDescription',
                'interfaceType',
                'hardwareInterface',
                'virtual',
                'sourceAddresses') `
            -Context "$role component role"
        $roleRecords[$role] = $record
    }
    $campusComponentId = Get-DuskFlowFenceRequiredInteger `
        $roleRecords.campus 'componentId' 'campus component role'
    $mobileComponentId = Get-DuskFlowFenceRequiredInteger `
        $roleRecords.mobile 'componentId' 'mobile component role'
    if ($campusComponentId -ne [long]$componentIds[0] -or
        $mobileComponentId -ne [long]$componentIds[1] -or
        $campusComponentId -eq $mobileComponentId) {
        throw 'PktMon component role IDs must exactly match [campus, mobile] componentIds.'
    }
    $capturedAt = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $evidence 'capturedAt' 'evidence manifest'),
            [ref] $capturedAt) -or
        $capturedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(10)) {
        throw 'Evidence capturedAt is invalid or implausibly in the future.'
    }

    $provenance = Get-DuskFlowFenceRequiredObject $evidence 'provenance' 'evidence manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $provenance `
        -Names @(
            'duskFlowFence',
            'v2rayN',
            'core',
            'operatingSystem',
            'evidenceTool',
            'runtimeBindingBefore',
            'runtimeBindingAfter') `
        -Context 'evidence provenance'
    $dff = Get-DuskFlowFenceRequiredObject $provenance 'duskFlowFence' 'evidence provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $dff `
        -Names @(
            'version',
            'sourceCommit',
            'buildKind',
            'publishable',
            'manifest',
            'payload',
            'payloadInventorySha256') `
        -Context 'DuskFlowFence evidence'
    if ((Get-DuskFlowFenceRequiredString $dff 'version' 'DuskFlowFence evidence') -cne $Version -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $dff 'sourceCommit' 'DuskFlowFence evidence'),
            $SourceCommit,
            [StringComparison]::OrdinalIgnoreCase) -or
        (Get-DuskFlowFenceRequiredString $dff 'buildKind' 'DuskFlowFence evidence') -cne 'release-candidate' -or
        (Get-DuskFlowFenceRequiredBoolean $dff 'publishable' 'DuskFlowFence evidence')) {
        throw 'Evidence does not identify this exact non-publishable release candidate.'
    }
    $candidateDescription = Get-DuskFlowFenceRequiredObject `
        $dff 'manifest' 'DuskFlowFence evidence'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $candidateDescription -Names @('path', 'size', 'sha256') `
        -Context 'candidate evidence'
    $candidateItem = Get-Item -LiteralPath $candidateManifest
    $candidateHash = (Get-FileHash -LiteralPath $candidateManifest -Algorithm SHA256).Hash
    if (-not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $candidateDescription 'path' 'candidate evidence'),
            [IO.Path]::GetFileName($candidateManifest),
            [StringComparison]::Ordinal) -or
        (Get-DuskFlowFenceRequiredInteger $candidateDescription 'size' 'candidate evidence') -ne
            $candidateItem.Length -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $candidateDescription 'sha256' 'candidate evidence'),
            $candidateHash,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Evidence candidate manifest path, size, or hash does not match.'
    }

    $actualPayload = @(Get-DuskFlowFencePayloadInventory -PayloadRoot $PayloadRoot)
    $actualPayloadDigest = Get-DuskFlowFencePayloadInventoryDigest -Inventory $actualPayload
    $evidencePayload = @(Get-DuskFlowFenceRequiredArray `
        $dff 'payload' 'DuskFlowFence evidence')
    if ($evidencePayload.Count -ne $actualPayload.Count) {
        throw 'Evidence must contain the complete candidate payload inventory.'
    }
    foreach ($actual in $actualPayload) {
        $matches = @($evidencePayload | Where-Object {
                Assert-DuskFlowFenceExactPropertySet `
                    -Object $_ -Names @('path', 'size', 'sha256') `
                    -Context 'payload evidence'
                [string]::Equals(
                    (Get-DuskFlowFenceRequiredString $_ 'path' 'payload evidence').Replace('\', '/'),
                    $actual.path,
                    [StringComparison]::Ordinal)
            })
        if ($matches.Count -ne 1 -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $matches[0] 'sha256' 'payload evidence'),
                $actual.sha256,
                [StringComparison]::OrdinalIgnoreCase) -or
            (Get-DuskFlowFenceRequiredInteger $matches[0] 'size' 'payload evidence') -ne
                $actual.size) {
            throw "Evidence payload hash mismatch: $($actual.path)"
        }
    }
    if (-not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $dff 'payloadInventorySha256' 'DuskFlowFence evidence'),
            $actualPayloadDigest,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Evidence payload inventory digest does not match the frozen candidate payload.'
    }

    $operatingSystem = Get-DuskFlowFenceRequiredObject `
        $provenance 'operatingSystem' 'evidence provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $operatingSystem `
        -Names @(
            'description',
            'version',
            'architecture',
            'displayVersion',
            'currentBuild',
            'updateBuildRevision') `
        -Context 'OS evidence'
    $build = 0
    if ([string]::IsNullOrWhiteSpace(
            (Get-DuskFlowFenceRequiredString $operatingSystem 'description' 'OS evidence')) -or
        [string]::IsNullOrWhiteSpace(
            (Get-DuskFlowFenceRequiredString $operatingSystem 'version' 'OS evidence')) -or
        [string]::IsNullOrWhiteSpace(
            (Get-DuskFlowFenceRequiredString $operatingSystem 'displayVersion' 'OS evidence')) -or
        -not [int]::TryParse(
            (Get-DuskFlowFenceRequiredString $operatingSystem 'currentBuild' 'OS evidence'),
            [ref] $build) -or
        $build -lt 22000 -or
        (Get-DuskFlowFenceRequiredInteger $operatingSystem 'updateBuildRevision' 'OS evidence') -lt 0 -or
        (Get-DuskFlowFenceRequiredString $operatingSystem 'architecture' 'OS evidence') -cne 'X64') {
        throw 'Evidence must contain a complete Windows 11 x64 OS identity.'
    }

    $v2rayN = Get-DuskFlowFenceRequiredObject $provenance 'v2rayN' 'evidence provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $v2rayN `
        -Names @(
            'declaredVersion',
            'detectedFileVersion',
            'detectedProductVersion',
            'file') `
        -Context 'v2rayN evidence'
    $v2rayVersion = Get-DuskFlowFenceRequiredString $v2rayN 'declaredVersion' 'v2rayN evidence'
    $v2rayFile = Get-DuskFlowFenceRequiredObject $v2rayN 'file' 'v2rayN evidence'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $v2rayFile -Names @('path', 'size', 'sha256') -Context 'v2rayN file evidence'
    $detectedV2rayFileVersion = Get-DuskFlowFenceRequiredString `
        $v2rayN 'detectedFileVersion' 'v2rayN evidence'
    $detectedV2rayProductVersion = Get-DuskFlowFenceRequiredString `
        $v2rayN 'detectedProductVersion' 'v2rayN evidence'
    if ($v2rayVersion -cne '7.23.4' -or
        ($detectedV2rayFileVersion -cne '7.23.4' -and
            $detectedV2rayFileVersion -cnotlike '7.23.4.*' -and
            $detectedV2rayProductVersion -cne '7.23.4' -and
            $detectedV2rayProductVersion -cnotlike '7.23.4.*' -and
            $detectedV2rayProductVersion -cnotlike '7.23.4+*') -or
        (Get-DuskFlowFenceRequiredString $v2rayFile 'path' 'v2rayN file evidence') -cne 'v2rayN.exe' -or
        (Get-DuskFlowFenceRequiredInteger $v2rayFile 'size' 'v2rayN file evidence') -le 0 -or
        (Get-DuskFlowFenceRequiredString $v2rayFile 'sha256' 'v2rayN file evidence') -notmatch
            '^[A-Fa-f0-9]{64}$') {
        throw 'Evidence must contain complete v2rayN 7.23.4 binary provenance.'
    }

    $core = Get-DuskFlowFenceRequiredObject $provenance 'core' 'evidence provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $core `
        -Names @('kind', 'declaredVersion', 'versionProbe', 'file') `
        -Context 'core evidence'
    $coreKind = Get-DuskFlowFenceRequiredString $core 'kind' 'core evidence'
    $coreVersion = Get-DuskFlowFenceRequiredString $core 'declaredVersion' 'core evidence'
    $coreFile = Get-DuskFlowFenceRequiredObject $core 'file' 'core evidence'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $coreFile -Names @('path', 'size', 'sha256') -Context 'core file evidence'
    $expectedCoreFile = $coreKind -ceq 'xray' ? 'xray.exe' : 'sing-box.exe'
    if ($coreKind -cnotin @('xray', 'sing-box') -or
        $coreVersion.Length -gt 128 -or $coreVersion.IndexOfAny([char[]]@("`r", "`n")) -ge 0 -or
        (Get-DuskFlowFenceRequiredString $coreFile 'path' 'core file evidence') -cne
            $expectedCoreFile -or
        (Get-DuskFlowFenceRequiredInteger $coreFile 'size' 'core file evidence') -le 0 -or
        (Get-DuskFlowFenceRequiredString $coreFile 'sha256' 'core file evidence') -notmatch
            '^[A-Fa-f0-9]{64}$') {
        throw 'Evidence must contain complete xray or sing-box core provenance.'
    }
    $coreProbe = Get-DuskFlowFenceRequiredObject `
        $core 'versionProbe' 'core evidence'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $coreProbe `
        -Names @('argument', 'exitCode', 'output', 'outputSha256') `
        -Context 'core version probe'
    $coreProbeOutput = Get-DuskFlowFenceRequiredString `
        $coreProbe 'output' 'core version probe'
    if ((Get-DuskFlowFenceRequiredString `
            $coreProbe 'argument' 'core version probe') -cne 'version' -or
        (Get-DuskFlowFenceRequiredInteger `
            $coreProbe 'exitCode' 'core version probe') -ne 0 -or
        $coreProbeOutput.Length -gt 16384 -or
        -not $coreProbeOutput.Contains($coreVersion, [StringComparison]::Ordinal) -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString `
                $coreProbe 'outputSha256' 'core version probe'),
            [Convert]::ToHexString(
                [Security.Cryptography.SHA256]::HashData(
                    [Text.Encoding]::UTF8.GetBytes($coreProbeOutput))),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Core version probe did not bind the declared core version to executable output.'
    }

    $candidateDocument = Read-DuskFlowFenceJsonObject `
        -Path $candidateManifest -Context 'Candidate manifest'
    $candidateTool = Get-DuskFlowFenceRequiredObject `
        $candidateDocument 'evidenceTool' 'candidate manifest'
    $candidateToolInventory = @(Get-DuskFlowFenceRequiredArray `
        $candidateTool 'inventory' 'candidate evidence tool')
    $candidateToolExecutable = @($candidateToolInventory | Where-Object {
            (Get-DuskFlowFenceRequiredString $_ 'path' 'candidate tool inventory') -ceq
                'DuskFlowFence.Tests.Leak.exe'
        })
    $evidenceTool = Get-DuskFlowFenceRequiredObject `
        $provenance 'evidenceTool' 'evidence provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $evidenceTool `
        -Names @('product', 'version', 'file', 'inventorySha256') `
        -Context 'evidence tool provenance'
    $evidenceToolFile = Get-DuskFlowFenceRequiredObject `
        $evidenceTool 'file' 'evidence tool provenance'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $evidenceToolFile -Names @('path', 'size', 'sha256') `
        -Context 'evidence tool file'
    if ((Get-DuskFlowFenceRequiredString $evidenceTool 'product' 'evidence tool provenance') -cne
            'DuskFlowFence.Tests.Leak' -or
        [string]::IsNullOrWhiteSpace(
            (Get-DuskFlowFenceRequiredString $evidenceTool 'version' 'evidence tool provenance')) -or
        $candidateToolExecutable.Count -ne 1 -or
        (Get-DuskFlowFenceRequiredString $evidenceToolFile 'path' 'evidence tool file') -cne
            'DuskFlowFence.Tests.Leak.exe' -or
        (Get-DuskFlowFenceRequiredInteger $evidenceToolFile 'size' 'evidence tool file') -ne
            (Get-DuskFlowFenceRequiredInteger $candidateToolExecutable[0] 'size' 'candidate tool inventory') -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $evidenceToolFile 'sha256' 'evidence tool file'),
            (Get-DuskFlowFenceRequiredString $candidateToolExecutable[0] 'sha256' 'candidate tool inventory'),
            [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $evidenceTool 'inventorySha256' 'evidence tool provenance'),
            (Get-DuskFlowFenceRequiredString $candidateTool 'inventorySha256' 'candidate evidence tool'),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Evidence was not produced by the exact frozen candidate leak-testing tool.'
    }

    $runtimeBeforeObject = Get-DuskFlowFenceRequiredObject `
        $provenance 'runtimeBindingBefore' 'evidence provenance'
    $runtimeAfterObject = Get-DuskFlowFenceRequiredObject `
        $provenance 'runtimeBindingAfter' 'evidence provenance'
    $restoreLifecycleForBinding = $scenario -cin @(
        'app-explicit-exit-restores',
        'app-crash-restores')
    $runtimeBefore = Assert-DuskFlowFenceRuntimeBindingSnapshot `
        -Snapshot $runtimeBeforeObject `
        -ExpectedState 'activeProtection' `
        -PayloadInventorySha256 $actualPayloadDigest `
        -PayloadInventory $actualPayload `
        -Context 'runtime binding before'
    $runtimeAfter = Assert-DuskFlowFenceRuntimeBindingSnapshot `
        -Snapshot $runtimeAfterObject `
        -ExpectedState ($restoreLifecycleForBinding ? 'restoredIdle' : 'activeProtection') `
        -PayloadInventorySha256 $actualPayloadDigest `
        -PayloadInventory $actualPayload `
        -Context 'runtime binding after'
    if ((Get-DuskFlowFenceRequiredString `
            $runtimeBeforeObject 'installedRoot' 'runtime binding before') -cne
        (Get-DuskFlowFenceRequiredString `
            $runtimeAfterObject 'installedRoot' 'runtime binding after')) {
        throw 'Before/after runtime bindings refer to different installation roots.'
    }
    foreach ($runtime in @($runtimeBefore, $runtimeAfter)) {
        if (-not $runtime.ProcessesByRole.Contains('v2rayN')) { continue }
        $liveV2ray = $runtime.ProcessesByRole.v2rayN
        if ((Get-DuskFlowFenceRequiredString `
                $liveV2ray 'expectedIdentity' 'live v2rayN') -cne
                'external/v2rayN.exe' -or
            (Get-DuskFlowFenceRequiredInteger `
                $liveV2ray 'size' 'live v2rayN') -ne
                (Get-DuskFlowFenceRequiredInteger `
                    $v2rayFile 'size' 'v2rayN file evidence') -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString `
                    $liveV2ray 'sha256' 'live v2rayN'),
                (Get-DuskFlowFenceRequiredString `
                    $v2rayFile 'sha256' 'v2rayN file evidence'),
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Runtime v2rayN process is not the binary recorded in provenance.'
        }
        $liveCore = $runtime.ProcessesByRole.realCore
        if ((Get-DuskFlowFenceRequiredString `
                $liveCore 'expectedIdentity' 'live real core') -cne
                "external/$expectedCoreFile" -or
            (Get-DuskFlowFenceRequiredInteger `
                $liveCore 'size' 'live real core') -ne
                (Get-DuskFlowFenceRequiredInteger `
                    $coreFile 'size' 'core file evidence') -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString `
                    $liveCore 'sha256' 'live real core'),
                (Get-DuskFlowFenceRequiredString `
                    $coreFile 'sha256' 'core file evidence'),
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Runtime real-core process is not the dynamically mapped binary in provenance.'
        }
    }
    if ($scenario -ceq 'service-restart-journal-first') {
        if ((Get-DuskFlowFenceRequiredInteger `
                $runtimeBefore.ProcessesByRole.service `
                'processId' 'service before restart') -eq
                (Get-DuskFlowFenceRequiredInteger `
                    $runtimeAfter.ProcessesByRole.service `
                    'processId' 'service after restart') -or
            (Get-DuskFlowFenceRequiredString `
                $runtimeBefore.Journal 'transactionId' 'journal before restart') -ceq
                (Get-DuskFlowFenceRequiredString `
                    $runtimeAfter.Journal 'transactionId' 'journal after restart') -or
            (Get-DuskFlowFenceRequiredString `
                $runtimeBefore.Journal 'wfpSessionKey' 'journal before restart') -ceq
                (Get-DuskFlowFenceRequiredString `
                    $runtimeAfter.Journal 'wfpSessionKey' 'journal after restart')) {
            throw 'Service restart evidence must change the service lifetime, recovery transaction, and WFP generation.'
        }
    }
    if ($scenario -ceq 'node-switch-subscription-xray') {
        $beforeCoreProcess = $runtimeBefore.ProcessesByRole.realCore
        $afterCoreProcess = $runtimeAfter.ProcessesByRole.realCore
        if ((Get-DuskFlowFenceRequiredInteger `
                $beforeCoreProcess 'processId' 'core before node switch') -eq
                (Get-DuskFlowFenceRequiredInteger `
                    $afterCoreProcess 'processId' 'core after node switch') -and
            (Get-DuskFlowFenceRequiredString `
                $beforeCoreProcess 'startedAt' 'core before node switch') -ceq
                (Get-DuskFlowFenceRequiredString `
                    $afterCoreProcess 'startedAt' 'core after node switch')) {
            throw 'Node-switch evidence must change the supervised real-core PID lifetime.'
        }
    }

    $assertions = Get-DuskFlowFenceRequiredObject $evidence 'assertions' 'evidence manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $assertions `
        -Names @(
            'campusSourceCount',
            'mobileSourceCount',
            'forbiddenDestinationCount',
            'expectedCampusDestinationCount',
            'expectedMobileDestinationCount',
            'authorizedCampusProxyDestinationCount',
            'authorizedCampusDohDestinationCount',
            'dohTargetCount',
            'proxyTargetCount',
            'ipv6TargetCount',
            'directTargetCount',
            'campusSources',
            'mobileSources',
            'forbiddenDestinations',
            'allowedCampusDns',
            'expectedCampusDestinations',
            'expectedMobileDestinations',
            'authorizedCampusProxyDestinations',
            'authorizedCampusDohDestinations',
            'dohTargets',
            'proxyTargets',
            'ipv6Targets',
            'directTargets',
            'campusDnsSuffix',
            'campusBeaconUri',
            'campusInternalPrefixes',
            'lifecycleCheck') `
        -Context 'evidence assertions'
    $assertionCounts = [ordered]@{}
    foreach ($name in @(
            'campusSourceCount',
            'mobileSourceCount',
            'forbiddenDestinationCount',
            'expectedCampusDestinationCount',
            'expectedMobileDestinationCount',
            'authorizedCampusProxyDestinationCount',
            'authorizedCampusDohDestinationCount',
            'dohTargetCount',
            'proxyTargetCount',
            'ipv6TargetCount',
            'directTargetCount')) {
        $value = Get-DuskFlowFenceRequiredInteger $assertions $name 'evidence assertions'
        if ($value -lt 0) {
            throw "Evidence assertion count cannot be negative: $name"
        }
        $assertionCounts[$name] = $value
    }
    if ($assertionCounts.campusSourceCount -le 0) {
        throw 'Evidence assertions must include at least one campus source.'
    }
    $assertionArrays = [ordered]@{}
    foreach ($name in @(
            'campusSources',
            'mobileSources',
            'forbiddenDestinations',
            'allowedCampusDns',
            'expectedCampusDestinations',
            'expectedMobileDestinations',
            'authorizedCampusProxyDestinations',
            'authorizedCampusDohDestinations',
            'dohTargets',
            'proxyTargets',
            'ipv6Targets',
            'directTargets',
            'campusInternalPrefixes')) {
        $assertionArrays[$name] = @(Get-DuskFlowFenceRequiredStringArray `
            $assertions $name 'evidence assertions')
    }
    if ($assertionArrays.campusSources.Count -ne $assertionCounts.campusSourceCount -or
        $assertionArrays.mobileSources.Count -ne $assertionCounts.mobileSourceCount -or
        $assertionArrays.forbiddenDestinations.Count -ne
            $assertionCounts.forbiddenDestinationCount -or
        $assertionArrays.expectedCampusDestinations.Count -ne
            $assertionCounts.expectedCampusDestinationCount -or
        $assertionArrays.expectedMobileDestinations.Count -ne
            $assertionCounts.expectedMobileDestinationCount -or
        $assertionArrays.authorizedCampusProxyDestinations.Count -ne
            $assertionCounts.authorizedCampusProxyDestinationCount -or
        $assertionArrays.authorizedCampusDohDestinations.Count -ne
            $assertionCounts.authorizedCampusDohDestinationCount -or
        $assertionArrays.dohTargets.Count -ne $assertionCounts.dohTargetCount -or
        $assertionArrays.proxyTargets.Count -ne $assertionCounts.proxyTargetCount -or
        $assertionArrays.ipv6Targets.Count -ne $assertionCounts.ipv6TargetCount -or
        $assertionArrays.directTargets.Count -ne $assertionCounts.directTargetCount -or
        @($assertionArrays.authorizedCampusProxyDestinations | Where-Object {
                $_ -cnotin $assertionArrays.expectedCampusDestinations
            }).Count -ne 0 -or
        @($assertionArrays.authorizedCampusDohDestinations | Where-Object {
                $_ -cnotin $assertionArrays.expectedCampusDestinations
            }).Count -ne 0) {
        throw 'Evidence assertion arrays do not match their declared counts.'
    }
    foreach ($address in @(
            $assertionArrays.campusSources +
            $assertionArrays.mobileSources +
            $assertionArrays.forbiddenDestinations +
            $assertionArrays.allowedCampusDns +
            $assertionArrays.expectedCampusDestinations +
            $assertionArrays.expectedMobileDestinations +
            $assertionArrays.authorizedCampusProxyDestinations +
            $assertionArrays.authorizedCampusDohDestinations +
            $assertionArrays.dohTargets +
            $assertionArrays.proxyTargets +
            $assertionArrays.ipv6Targets +
            $assertionArrays.directTargets)) {
        $parsedAddress = $null
        if (-not [Net.IPAddress]::TryParse($address, [ref]$parsedAddress) -or
            $parsedAddress.ToString() -cne $address) {
            throw "Evidence assertion contains a non-canonical IP address: $address"
        }
    }
    $campusRoleSources = @(Get-DuskFlowFenceRequiredStringArray `
        $roleRecords.campus 'sourceAddresses' 'campus component role')
    $mobileRoleSources = @(Get-DuskFlowFenceRequiredStringArray `
        $roleRecords.mobile 'sourceAddresses' 'mobile component role')
    if (($campusRoleSources -join "`0") -cne
            ($assertionArrays.campusSources -join "`0") -or
        ($mobileRoleSources -join "`0") -cne
            ($assertionArrays.mobileSources -join "`0")) {
        throw 'PktMon role source addresses must exactly match the scenario source assertions.'
    }
    foreach ($role in @('campus', 'mobile')) {
        $record = $roleRecords[$role]
        foreach ($name in @('interfaceId', 'interfaceName', 'interfaceDescription')) {
            [void](Get-DuskFlowFenceRequiredString $record $name "$role component role")
        }
        $interfaceType = Get-DuskFlowFenceRequiredString `
            $record 'interfaceType' "$role component role"
        if ($interfaceType -cin @('Loopback', 'Tunnel', 'Unknown')) {
            throw "$role component role is not a physical Windows network interface."
        }
        if (-not (Get-DuskFlowFenceRequiredBoolean `
                $record 'hardwareInterface' "$role component role") -or
            (Get-DuskFlowFenceRequiredBoolean `
                $record 'virtual' "$role component role")) {
            throw "$role component role was not proven as a non-virtual Get-NetAdapter hardware interface."
        }
    }

    $lifecycleCheck = Get-DuskFlowFenceRequiredString `
        $assertions 'lifecycleCheck' 'evidence assertions'
    $restoreLifecycleScenario = $scenario -cin @(
        'app-explicit-exit-restores',
        'app-crash-restores')
    if (($restoreLifecycleScenario -and $lifecycleCheck -cne 'verify-idle') -or
        (-not $restoreLifecycleScenario -and $lifecycleCheck -cne 'none')) {
        throw 'Evidence lifecycle check does not match the scenario contract.'
    }
    foreach ($dnsServer in $assertionArrays.allowedCampusDns) {
        $insideCampus = $false
        foreach ($prefix in $assertionArrays.campusInternalPrefixes) {
            if (Test-DuskFlowFenceAddressInPrefix $dnsServer $prefix) {
                $insideCampus = $true
                break
            }
        }
        if (-not $insideCampus) {
            throw 'Every allowed campus DNS server must be inside a declared campus prefix.'
        }
    }
    if ($assertionArrays.allowedCampusDns.Count -le 0 -or
        @($assertionArrays.allowedCampusDns | Where-Object {
                $_ -cin $assertionArrays.expectedCampusDestinations
            }).Count -le 0) {
        throw 'Every physical scenario must positively observe an explicit campus-internal DNS server on campus.'
    }
    if ($assertionArrays.dohTargets.Count -le 0) {
        throw 'Every physical scenario must classify at least one controlled encrypted-DNS bootstrap target.'
    }
    $campusDnsSuffix = Get-DuskFlowFenceRequiredString `
        $assertions 'campusDnsSuffix' 'evidence assertions'
    $campusBeaconUri = Get-DuskFlowFenceRequiredString `
        $assertions 'campusBeaconUri' 'evidence assertions'
    $beacon = $null
    if ($campusDnsSuffix -notmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' -or
        -not [Uri]::TryCreate($campusBeaconUri, [UriKind]::Absolute, [ref]$beacon) -or
        $beacon.Scheme -cnotin @('http', 'https') -or
        -not [string]::IsNullOrEmpty($beacon.UserInfo)) {
        throw 'Evidence must bind a canonical campus DNS suffix and credential-free HTTP(S) beacon URI.'
    }
    if ($assertionCounts.proxyTargetCount -le 0 -or
        $assertionCounts.ipv6TargetCount -le 0 -or
        $assertionCounts.directTargetCount -le 0 -or
        @($assertionArrays.ipv6Targets | Where-Object {
                ([Net.IPAddress]::Parse($_)).AddressFamily -ne
                    [Net.Sockets.AddressFamily]::InterNetworkV6
            }).Count -ne 0 -or
        @($assertionArrays.directTargets | Where-Object {
                ([Net.IPAddress]::Parse($_)).AddressFamily -ne
                    [Net.Sockets.AddressFamily]::InterNetwork
            }).Count -ne 0) {
        throw 'Formal evidence requires explicit proxy, IPv6, and IPv4 direct-rule probe targets.'
    }
    foreach ($target in @(
            $assertionArrays.dohTargets +
            $assertionArrays.expectedMobileDestinations +
            $assertionArrays.authorizedCampusProxyDestinations +
            $assertionArrays.authorizedCampusDohDestinations)) {
        $insideCampus = $false
        foreach ($prefix in $assertionArrays.campusInternalPrefixes) {
            if (Test-DuskFlowFenceAddressInPrefix $target $prefix) {
                $insideCampus = $true
                break
            }
        }
        if (-not (Test-DuskFlowFencePublicDestination $target) -or
            $insideCampus -or
            $target -cin $assertionArrays.allowedCampusDns) {
            throw 'Proxy/DoH evidence targets must be public and outside campus/DNS address space.'
        }
    }
    $mobileOnlyTargetScenarios = @(
        'wired-campus-wifi-mobile-xray',
        'wifi-campus-usb-mobile-xray',
        'mobile-restore-revokes-override-xray',
        'node-switch-subscription-xray',
        'wired-campus-wifi-mobile-sing-box',
        'service-restart-journal-first')
    $mobileEvidenceScenarios = @($mobileOnlyTargetScenarios) + @(
        'app-explicit-exit-restores',
        'app-crash-restores')
    if ($scenario -cin $mobileEvidenceScenarios) {
        if ($assertionCounts.forbiddenDestinationCount -le 0 -or
            $assertionCounts.expectedMobileDestinationCount -le 0 -or
            @($assertionArrays.expectedMobileDestinations | Where-Object {
                    $_ -cnotin $assertionArrays.forbiddenDestinations
                }).Count -ne 0 -or
            @($assertionArrays.dohTargets | Where-Object {
                    $_ -cnotin $assertionArrays.forbiddenDestinations -or
                    $_ -cnotin $assertionArrays.expectedMobileDestinations
                }).Count -ne 0) {
            throw 'Mobile proxy and DoH targets must be campus-forbidden and positively observed on mobile.'
        }
        $proxyTargets = @($assertionArrays.expectedMobileDestinations | Where-Object {
                $_ -cnotin $assertionArrays.dohTargets
            })
        if ($proxyTargets.Count -le 0) {
            throw 'Mobile evidence must include a public proxy-node target distinct from its DoH targets.'
        }
        if ($scenario -ceq 'node-switch-subscription-xray' -and
            $proxyTargets.Count -lt 2) {
            throw 'Node-switch evidence must name distinct old and new public proxy targets on mobile.'
        }
    }
    if ($scenario -ceq 'mobile-loss-blocked-xray') {
        $blockedProxyTargets = @($assertionArrays.forbiddenDestinations | Where-Object {
                $_ -cnotin $assertionArrays.dohTargets -and
                (Test-DuskFlowFencePublicDestination $_)
            })
        if ($blockedProxyTargets.Count -le 0 -or
            @($assertionArrays.dohTargets | Where-Object {
                    $_ -cnotin $assertionArrays.forbiddenDestinations
                }).Count -ne 0 -or
            $assertionCounts.expectedMobileDestinationCount -ne 0) {
            throw 'Mobile-loss evidence must block a public proxy target and every classified DoH target without mobile positive flow.'
        }
    }
    if ($scenario -ceq 'mobile-loss-temporary-campus-override-xray') {
        if ($assertionCounts.authorizedCampusProxyDestinationCount -le 0 -or
            $assertionCounts.authorizedCampusDohDestinationCount -le 0 -or
            @($assertionArrays.authorizedCampusProxyDestinations | Where-Object {
                    $_ -cin $assertionArrays.authorizedCampusDohDestinations
                }).Count -ne 0 -or
            ($assertionArrays.dohTargets -join "`0") -cne
                ($assertionArrays.authorizedCampusDohDestinations -join "`0") -or
            @($assertionArrays.authorizedCampusProxyDestinations | Where-Object {
                    ([Net.IPAddress]::Parse($_)).AddressFamily -eq
                        [Net.Sockets.AddressFamily]::InterNetworkV6
                }).Count -le 0) {
            throw 'Temporary override must separately prove authorized public proxy (including IPv6) and DoH campus flows.'
        }
    }
    elseif ($assertionCounts.authorizedCampusProxyDestinationCount -ne 0 -or
        $assertionCounts.authorizedCampusDohDestinationCount -ne 0) {
        throw 'Authorized campus proxy/DoH targets are valid only for the temporary override scenario.'
    }
    $files = @(Get-DuskFlowFenceRequiredArray $evidence 'files' 'evidence manifest')
    $expectedEvidenceFileCount = $restoreLifecycleScenario ? 7 : 6
    if ($files.Count -ne $expectedEvidenceFileCount) {
        throw 'Evidence manifest file count does not match its lifecycle contract.'
    }
    $verifiedNames = @($files | ForEach-Object {
            Assert-DuskFlowFenceEvidenceFileRecord $_ $evidenceDirectory
        })
    $requiredEvidenceNames = @(
        'capture.etl',
        'capture-campus.pcapng',
        'capture-mobile.pcapng',
        'pktmon-components.json',
        'report.json',
        'service-evidence.json')
    if ($restoreLifecycleScenario) {
        $requiredEvidenceNames += 'lifecycle-report.json'
    }
    foreach ($requiredName in $requiredEvidenceNames) {
        if (@($verifiedNames | Where-Object { $_ -ceq $requiredName }).Count -ne 1) {
            throw "Evidence file set is missing $requiredName."
        }
    }
    [void](Assert-DuskFlowFenceServiceEvidence `
        -Path (Join-Path $evidenceDirectory 'service-evidence.json') `
        -Scenario $scenario `
        -PayloadInventorySha256 $actualPayloadDigest `
        -AssertionArrays $assertionArrays `
        -CampusDnsSuffix $campusDnsSuffix `
        -CampusBeaconUri $campusBeaconUri `
        -RuntimeBefore $runtimeBefore `
        -RuntimeAfter $runtimeAfter `
        -CampusRole $roleRecords.campus `
        -MobileRole $roleRecords.mobile)
    $pktmonComponentPath = Join-Path $evidenceDirectory 'pktmon-components.json'
    $pktmonJson = Get-Content -LiteralPath $pktmonComponentPath -Raw
    $pktmonOptions = [Text.Json.JsonDocumentOptions]::new()
    $pktmonOptions.AllowTrailingCommas = $false
    $pktmonOptions.CommentHandling = [Text.Json.JsonCommentHandling]::Disallow
    $pktmonOptions.MaxDepth = 64
    $pktmonDocument = [Text.Json.JsonDocument]::Parse($pktmonJson, $pktmonOptions)
    try {
        Assert-DuskFlowFenceJsonElementHasUniqueProperties `
            -Element $pktmonDocument.RootElement -Context '$.pktmon-components'
        foreach ($role in @('campus', 'mobile')) {
            $record = $roleRecords[$role]
            $roleComponentId = Get-DuskFlowFenceRequiredInteger `
                $record 'componentId' "$role component role"
            $identities = @(
                (Get-DuskFlowFenceRequiredString `
                    $record 'interfaceId' "$role component role"),
                (Get-DuskFlowFenceRequiredString `
                    $record 'interfaceName' "$role component role"),
                (Get-DuskFlowFenceRequiredString `
                    $record 'interfaceDescription' "$role component role"))
            if (-not (Test-DuskFlowFencePktmonComponentBinding `
                    -Element $pktmonDocument.RootElement `
                    -ComponentId $roleComponentId `
                    -InterfaceIdentities $identities)) {
                throw "PktMon JSON does not bind the declared $role component to its Windows interface identity."
            }
        }
    }
    finally {
        $pktmonDocument.Dispose()
    }
    try {
        $report = Read-DuskFlowFenceJsonObject `
            -Path (Join-Path $evidenceDirectory 'report.json') `
            -Context 'Evidence report'
        Assert-DuskFlowFenceExactPropertySet `
            -Object $report `
            -Names @(
                'scenarioLabel',
                'analyzedAt',
                'parsedPacketCount',
                'campusOutboundPacketCount',
                'mobileOutboundPacketCount',
                'violationCount',
                'violations',
                'observedExpectedCampusDestinations',
                'observedExpectedMobileDestinations',
                'passed') `
            -Context 'evidence report'
    }
    catch {
        throw "Evidence report is invalid: $($_.Exception.Message)"
    }
    $analyzedAt = [DateTimeOffset]::MinValue
    $violations = @(Get-DuskFlowFenceRequiredArray $report 'violations' 'evidence report')
    $observedCampus = @(Get-DuskFlowFenceRequiredStringArray `
        $report 'observedExpectedCampusDestinations' 'evidence report')
    $observedMobile = @(Get-DuskFlowFenceRequiredStringArray `
        $report 'observedExpectedMobileDestinations' 'evidence report')
    $parsedPackets = Get-DuskFlowFenceRequiredInteger $report 'parsedPacketCount' 'evidence report'
    $campusPackets = Get-DuskFlowFenceRequiredInteger $report 'campusOutboundPacketCount' 'evidence report'
    $mobilePackets = Get-DuskFlowFenceRequiredInteger $report 'mobileOutboundPacketCount' 'evidence report'
    if (-not (Get-DuskFlowFenceRequiredBoolean $report 'passed' 'evidence report') -or
        (Get-DuskFlowFenceRequiredString $report 'scenarioLabel' 'evidence report') -cne $scenario -or
        -not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString $report 'analyzedAt' 'evidence report'),
            [ref]$analyzedAt) -or
        $analyzedAt -gt $capturedAt.AddMinutes(1) -or
        $analyzedAt -lt $capturedAt.AddMinutes(-20) -or
        $parsedPackets -le 0 -or $campusPackets -lt 0 -or $mobilePackets -lt 0 -or
        (Get-DuskFlowFenceRequiredInteger $report 'violationCount' 'evidence report') -ne 0 -or
        $violations.Count -ne 0 -or
        $observedCampus.Count -ne $assertionCounts.expectedCampusDestinationCount -or
        $observedMobile.Count -ne $assertionCounts.expectedMobileDestinationCount) {
        throw 'Evidence report is empty, inconsistent with its scenario/assertions, or did not pass.'
    }

    $candidateToolPath = Join-Path $candidateDirectory `
        'tools\leak-testing\DuskFlowFence.Tests.Leak.exe'
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $candidateToolPath -AllowedRoot $candidateDirectory)
    $campusPcapPath = Join-Path $evidenceDirectory 'capture-campus.pcapng'
    $mobilePcapPath = Join-Path $evidenceDirectory 'capture-mobile.pcapng'
    $analysisArguments = @(
        'analyze',
        '--pcap',
        $campusPcapPath,
        '--pcap',
        $mobilePcapPath,
        '--scenario',
        $scenario)
    foreach ($mapping in @(
            @{ Key = 'campusSources'; Option = '--campus-source' },
            @{ Key = 'mobileSources'; Option = '--mobile-source' },
            @{ Key = 'forbiddenDestinations'; Option = '--forbid' },
            @{ Key = 'allowedCampusDns'; Option = '--allow-campus-dns' },
            @{ Key = 'expectedCampusDestinations'; Option = '--expect-campus' },
            @{ Key = 'expectedMobileDestinations'; Option = '--expect-mobile' },
            @{ Key = 'authorizedCampusProxyDestinations'; Option = '--expect-campus-proxy' },
            @{ Key = 'authorizedCampusDohDestinations'; Option = '--expect-campus-doh' },
            @{ Key = 'dohTargets'; Option = '--doh-target' },
            @{ Key = 'campusInternalPrefixes'; Option = '--campus-prefix' })) {
        foreach ($value in $assertionArrays[$mapping.Key]) {
            $analysisArguments += @($mapping.Option, $value)
        }
    }
    $rerunOutput = @(& $candidateToolPath @analysisArguments 2>&1)
    $rerunExitCode = $LASTEXITCODE
    if ($rerunExitCode -ne 0) {
        throw "Frozen candidate analyzer rejected $scenario with exit code $rerunExitCode."
    }
    try {
        $rerun = ConvertFrom-DuskFlowFenceStrictJsonObject `
            -Json ($rerunOutput -join "`n") `
            -Context 'Recomputed evidence report'
        Assert-DuskFlowFenceExactPropertySet `
            -Object $rerun `
            -Names @(
                'scenarioLabel',
                'analyzedAt',
                'parsedPacketCount',
                'campusOutboundPacketCount',
                'mobileOutboundPacketCount',
                'violationCount',
                'violations',
                'observedExpectedCampusDestinations',
                'observedExpectedMobileDestinations',
                'passed') `
            -Context 'recomputed evidence report'
    }
    catch {
        throw "Frozen candidate analyzer produced invalid JSON: $($_.Exception.Message)"
    }
    $rerunObservedCampus = @(Get-DuskFlowFenceRequiredStringArray `
        $rerun 'observedExpectedCampusDestinations' 'recomputed evidence report')
    $rerunObservedMobile = @(Get-DuskFlowFenceRequiredStringArray `
        $rerun 'observedExpectedMobileDestinations' 'recomputed evidence report')
    if (-not (Get-DuskFlowFenceRequiredBoolean $rerun 'passed' 'recomputed evidence report') -or
        (Get-DuskFlowFenceRequiredString $rerun 'scenarioLabel' 'recomputed evidence report') -cne
            $scenario -or
        (Get-DuskFlowFenceRequiredInteger $rerun 'parsedPacketCount' 'recomputed evidence report') -ne
            $parsedPackets -or
        (Get-DuskFlowFenceRequiredInteger $rerun 'campusOutboundPacketCount' 'recomputed evidence report') -ne
            $campusPackets -or
        (Get-DuskFlowFenceRequiredInteger $rerun 'mobileOutboundPacketCount' 'recomputed evidence report') -ne
            $mobilePackets -or
        (Get-DuskFlowFenceRequiredInteger $rerun 'violationCount' 'recomputed evidence report') -ne 0 -or
        @(Get-DuskFlowFenceRequiredArray $rerun 'violations' 'recomputed evidence report').Count -ne 0 -or
        ($rerunObservedCampus -join "`0") -cne ($observedCampus -join "`0") -or
        ($rerunObservedMobile -join "`0") -cne ($observedMobile -join "`0")) {
        throw 'Stored evidence report does not match a fresh analysis by the frozen candidate tool.'
    }

    $campusOnlyArguments = @(
        'analyze',
        '--pcap',
        $campusPcapPath,
        '--scenario',
        "$scenario-campus-component")
    foreach ($mapping in @(
            @{ Key = 'campusSources'; Option = '--campus-source' },
            @{ Key = 'forbiddenDestinations'; Option = '--forbid' },
            @{ Key = 'allowedCampusDns'; Option = '--allow-campus-dns' },
            @{ Key = 'expectedCampusDestinations'; Option = '--expect-campus' },
            @{ Key = 'authorizedCampusProxyDestinations'; Option = '--expect-campus-proxy' },
            @{ Key = 'authorizedCampusDohDestinations'; Option = '--expect-campus-doh' },
            @{ Key = 'dohTargets'; Option = '--doh-target' },
            @{ Key = 'campusInternalPrefixes'; Option = '--campus-prefix' })) {
        foreach ($value in $assertionArrays[$mapping.Key]) {
            $campusOnlyArguments += @($mapping.Option, $value)
        }
    }
    $campusOnlyOutput = @(& $candidateToolPath @campusOnlyArguments 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw 'Frozen analyzer rejected the campus-component-only PCAP.'
    }
    $campusOnlyReport = ConvertFrom-DuskFlowFenceStrictJsonObject `
        -Json ($campusOnlyOutput -join "`n") -Context 'Campus component report'
    if (-not (Get-DuskFlowFenceRequiredBoolean `
            $campusOnlyReport 'passed' 'campus component report') -or
        (Get-DuskFlowFenceRequiredInteger `
            $campusOnlyReport 'parsedPacketCount' 'campus component report') -le 0 -or
        (Get-DuskFlowFenceRequiredInteger `
            $campusOnlyReport 'campusOutboundPacketCount' 'campus component report') -le 0 -or
        (Get-DuskFlowFenceRequiredInteger `
            $campusOnlyReport 'violationCount' 'campus component report') -ne 0) {
        throw 'Campus component PCAP does not independently prove live, leak-free campus traffic.'
    }

    if ($scenario -cin $mobileOnlyTargetScenarios) {
        $mobileOnlyArguments = @(
            'analyze',
            '--pcap',
            $mobilePcapPath,
            '--scenario',
            "$scenario-mobile-component")
        foreach ($mapping in @(
                @{ Key = 'campusSources'; Option = '--campus-source' },
                @{ Key = 'mobileSources'; Option = '--mobile-source' },
                @{ Key = 'forbiddenDestinations'; Option = '--forbid' },
                @{ Key = 'allowedCampusDns'; Option = '--allow-campus-dns' },
                @{ Key = 'expectedMobileDestinations'; Option = '--expect-mobile' },
                @{ Key = 'dohTargets'; Option = '--doh-target' },
                @{ Key = 'campusInternalPrefixes'; Option = '--campus-prefix' })) {
            foreach ($value in $assertionArrays[$mapping.Key]) {
                $mobileOnlyArguments += @($mapping.Option, $value)
            }
        }
        $mobileOnlyOutput = @(& $candidateToolPath @mobileOnlyArguments 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw 'Frozen analyzer rejected the mobile-component-only PCAP.'
        }
        $mobileOnlyReport = ConvertFrom-DuskFlowFenceStrictJsonObject `
            -Json ($mobileOnlyOutput -join "`n") -Context 'Mobile component report'
        if (-not (Get-DuskFlowFenceRequiredBoolean `
                $mobileOnlyReport 'passed' 'mobile component report') -or
            (Get-DuskFlowFenceRequiredInteger `
                $mobileOnlyReport 'parsedPacketCount' 'mobile component report') -le 0 -or
            (Get-DuskFlowFenceRequiredInteger `
                $mobileOnlyReport 'mobileOutboundPacketCount' 'mobile component report') -le 0 -or
            (Get-DuskFlowFenceRequiredInteger `
                $mobileOnlyReport 'violationCount' 'mobile component report') -ne 0) {
            throw 'Mobile component PCAP does not independently prove the expected proxy target on mobile.'
        }
    }
    foreach ($pcapName in @('capture-campus.pcapng', 'capture-mobile.pcapng')) {
        $pcapRecord = @($files | Where-Object {
                (Get-DuskFlowFenceRequiredString $_ 'name' 'evidence file') -ceq $pcapName
            })
        $pcapPath = Join-Path $evidenceDirectory $pcapName
        if ($pcapRecord.Count -ne 1 -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString `
                    $pcapRecord[0] 'sha256' 'evidence PCAPNG'),
                (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Evidence $pcapName changed while it was being reanalyzed."
        }
    }

    if ($restoreLifecycleScenario) {
        $lifecycleReport = Read-DuskFlowFenceJsonObject `
            -Path (Join-Path $evidenceDirectory 'lifecycle-report.json') `
            -Context 'Lifecycle report'
        Assert-DuskFlowFenceExactPropertySet `
            -Object $lifecycleReport `
            -Names @(
                'operation',
                'capturedAt',
                'service',
                'dnsCheckpointPresent',
                'recoveryJournalPresent',
                'isClean',
                'findings') `
            -Context 'lifecycle report'
        $lifecycleService = Get-DuskFlowFenceRequiredObject `
            $lifecycleReport 'service' 'lifecycle report'
        Assert-DuskFlowFenceExactPropertySet `
            -Object $lifecycleService -Names @('state', 'canStop', 'detail') `
            -Context 'lifecycle service'
        if ((Get-DuskFlowFenceRequiredString $lifecycleReport 'operation' 'lifecycle report') -cne
                'verify-idle' -or
            -not (Get-DuskFlowFenceRequiredBoolean $lifecycleReport 'isClean' 'lifecycle report') -or
            (Get-DuskFlowFenceRequiredBoolean $lifecycleReport 'dnsCheckpointPresent' 'lifecycle report') -or
            (Get-DuskFlowFenceRequiredBoolean $lifecycleReport 'recoveryJournalPresent' 'lifecycle report') -or
            (Get-DuskFlowFenceRequiredString $lifecycleService 'state' 'lifecycle service') -cne
                'running') {
            throw 'App exit/crash evidence does not prove a running idle service with a clean restored baseline.'
        }
        [void](Get-DuskFlowFenceRequiredArray $lifecycleReport 'findings' 'lifecycle report')
    }

    switch ($scenario) {
        { $_ -in @('wired-campus-wifi-mobile-xray', 'wifi-campus-usb-mobile-xray',
                'wired-campus-wifi-mobile-sing-box') } {
            if ($componentIds.Count -lt 2 -or $campusPackets -le 0 -or
                $mobilePackets -le 0 -or
                $assertionCounts.expectedCampusDestinationCount -le 0 -or
                $assertionCounts.expectedMobileDestinationCount -le 0) {
                throw 'Dual-egress evidence must positively observe both campus and mobile expected flows on at least two PktMon components.'
            }
        }
        'mobile-loss-blocked-xray' {
            if ($assertionCounts.forbiddenDestinationCount -le 0 -or
                $campusPackets -le 0) {
                throw 'Mobile-loss blocking evidence must declare forbidden proxy targets and capture live campus traffic.'
            }
        }
        'mobile-loss-temporary-campus-override-xray' {
            if ($campusPackets -le 0 -or
                $assertionCounts.expectedCampusDestinationCount -le 0) {
                throw 'Temporary-campus-override evidence must positively observe the declared campus flow.'
            }
        }
        { $_ -cin @('app-explicit-exit-restores', 'app-crash-restores') } {
            if ($campusPackets -le 0 -or
                $assertionCounts.expectedCampusDestinationCount -le 0 -or
                $lifecycleCheck -cne 'verify-idle') {
                throw 'App exit/crash restore evidence must positively observe baseline campus flow and pass Maintenance verify-idle.'
            }
        }
        default {
            if ($mobilePackets -le 0 -or
                $assertionCounts.expectedMobileDestinationCount -le 0) {
                throw "Scenario $scenario must positively observe a declared mobile flow."
            }
        }
    }

    return [pscustomobject]@{
        SchemaVersion = 2
        Result = 'passed'
        ScenarioLabel = $scenario
        CapturedAt = $capturedAt
        Sha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
        Path = $manifestPath
        Payload = $actualPayload
        PayloadInventorySha256 = $actualPayloadDigest
        V2rayNVersion = $v2rayVersion
        CoreKind = $coreKind
        CoreVersion = $coreVersion
        WindowsBuild = $build
        CaptureTuple = @(
            (Get-FileHash -LiteralPath (Join-Path $evidenceDirectory 'capture.etl') `
                -Algorithm SHA256).Hash,
            (Get-FileHash -LiteralPath $campusPcapPath -Algorithm SHA256).Hash,
            (Get-FileHash -LiteralPath $mobilePcapPath -Algorithm SHA256).Hash) -join ':'
    }
}

function Assert-DuskFlowFenceEvidenceSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string[]] $EvidenceManifestPath,
        [Parameter(Mandatory = $true)] [string] $CandidateManifestPath,
        [Parameter(Mandatory = $true)] [string] $PayloadRoot,
        [Parameter(Mandatory = $true)] [string] $Version,
        [Parameter(Mandatory = $true)] [string] $SourceCommit
    )

    if ($EvidenceManifestPath.Count -lt $DuskFlowFenceRequiredReleaseScenarios.Count) {
        throw "Formal promotion requires at least $($DuskFlowFenceRequiredReleaseScenarios.Count) independent scenario manifests."
    }
    $records = [Collections.Generic.List[object]]::new()
    $seenPaths = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    $seenScenarios = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    $seenCaptureTuples = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $EvidenceManifestPath) {
        $fullPath = [IO.Path]::GetFullPath($path)
        if (-not $seenPaths.Add($fullPath)) {
            throw "Evidence manifest path was supplied more than once: $fullPath"
        }
        $record = Assert-DuskFlowFenceEvidenceManifest `
            -EvidenceManifestPath $fullPath `
            -CandidateManifestPath $CandidateManifestPath `
            -PayloadRoot $PayloadRoot `
            -Version $Version `
            -SourceCommit $SourceCommit
        if (-not $seenScenarios.Add($record.ScenarioLabel)) {
            throw "Evidence scenario was supplied more than once: $($record.ScenarioLabel)"
        }
        if (-not $seenCaptureTuples.Add($record.CaptureTuple)) {
            throw "Independent physical scenarios cannot reuse the same ETL/PCAP capture tuple: $($record.ScenarioLabel)"
        }
        $records.Add($record)
    }
    foreach ($required in $DuskFlowFenceRequiredReleaseScenarios.GetEnumerator()) {
        $match = @($records | Where-Object ScenarioLabel -CEQ $required.Key)
        if ($match.Count -ne 1 -or $match[0].CoreKind -cne $required.Value) {
            throw "Required scenario $($required.Key) must be supplied exactly once with core $($required.Value)."
        }
    }
    return @($records)
}

function Assert-DuskFlowFenceSha256Manifest {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string] $Directory)

    $root = [IO.Path]::GetFullPath($Directory)
    [void](Assert-DuskFlowFencePathWithinRoot -Path $root -AllowedRoot $root)
    $manifestPath = Join-Path $root 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'Candidate SHA256SUMS.txt is missing.'
    }
    $records = [Collections.Generic.Dictionary[string, string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($line in @(Get-Content -LiteralPath $manifestPath)) {
        if ($line -cnotmatch '^([A-F0-9]{64}) \*(.+)$') {
            throw "Candidate SHA256SUMS contains an invalid record: $line"
        }
        $hash = $Matches[1]
        $relative = $Matches[2]
        $segments = $relative.Split('/')
        if ([IO.Path]::IsPathRooted($relative) -or
            $relative.Contains('\') -or
            $relative.Contains(':') -or
            $segments.Count -eq 0 -or
            @($segments | Where-Object {
                    [string]::IsNullOrWhiteSpace($_) -or $_ -cin @('.', '..')
                }).Count -ne 0 -or
            -not $records.TryAdd($relative, $hash)) {
            throw "Candidate SHA256SUMS contains an unsafe or duplicate path: $relative"
        }
        $path = Join-Path $root $relative.Replace('/', '\')
        [void](Assert-DuskFlowFencePathWithinRoot -Path $path -AllowedRoot $root)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Candidate SHA256SUMS references a missing file: $relative"
        }
        $item = Get-Item -LiteralPath $path -Force
        $canonicalRelative = [IO.Path]::GetRelativePath(
            $root,
            $item.FullName).Replace('\', '/')
        if ($canonicalRelative -cne $relative -or
            $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            -not [string]::IsNullOrWhiteSpace([string]$item.LinkType) -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -cne $hash) {
            throw "Candidate SHA256SUMS path casing, file identity, or hash mismatch: $relative"
        }
    }
    foreach ($entry in Get-ChildItem -LiteralPath $root -Recurse -Force) {
        if ($entry.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            -not [string]::IsNullOrWhiteSpace([string]$entry.LinkType)) {
            throw "Candidate tree contains a link or reparse point: $($entry.FullName)"
        }
        if (-not $entry.PSIsContainer -and $entry.FullName -ne $manifestPath) {
            $relative = [IO.Path]::GetRelativePath(
                $root,
                $entry.FullName).Replace('\', '/')
            if (-not $records.ContainsKey($relative) -or
                $records.Keys -cnotcontains $relative) {
                throw "Candidate file is not covered by SHA256SUMS: $relative"
            }
        }
    }
    if ($records.Count -eq 0) {
        throw 'Candidate SHA256SUMS cannot be empty.'
    }
    return (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
}

function Assert-DuskFlowFenceCandidateManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $CandidateDirectory,
        [Parameter(Mandatory = $true)] [string] $Version,
        [Parameter(Mandatory = $true)] [string] $RepositoryOwner,
        [Parameter(Mandatory = $true)] [string] $RepositoryName,
        [Parameter(Mandatory = $true)] [object] $Source,
        [Parameter(Mandatory = $true)] [string] $ExpectedSignerThumbprint
    )

    $candidateRoot = [IO.Path]::GetFullPath($CandidateDirectory)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $candidateRoot -AllowedRoot $candidateRoot)
    [void](Assert-DuskFlowFenceSha256Manifest -Directory $candidateRoot)
    $manifestPath = Join-Path $candidateRoot 'candidate-manifest.json'
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $manifestPath -AllowedRoot $candidateRoot)
    $manifest = Read-DuskFlowFenceJsonObject `
        -Path $manifestPath -Context 'Candidate manifest'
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
            'sourceArchive',
            'candidateCreatedAt',
            'candidateInventory',
            'candidateInventorySha256',
            'payloadInventory',
            'payloadInventorySha256',
            'installerPayloadInventorySha256',
            'evidenceTool',
            'installer',
            'signing') `
        -Context 'candidate manifest'
    if ((Get-DuskFlowFenceRequiredInteger $manifest 'schemaVersion' 'candidate manifest') -ne 2 -or
        (Get-DuskFlowFenceRequiredString $manifest 'product' 'candidate manifest') -cne 'DuskFlowFence' -or
        (Get-DuskFlowFenceRequiredString $manifest 'version' 'candidate manifest') -cne $Version -or
        (Get-DuskFlowFenceRequiredString $manifest 'license' 'candidate manifest') -cne 'AGPL-3.0-only' -or
        (Get-DuskFlowFenceRequiredString $manifest 'buildKind' 'candidate manifest') -cne 'release-candidate' -or
        (Get-DuskFlowFenceRequiredBoolean $manifest 'publishable' 'candidate manifest') -or
        -not (Get-DuskFlowFenceRequiredBoolean $manifest 'updateFeedEnabled' 'candidate manifest') -or
        (Get-DuskFlowFenceRequiredString $manifest 'runtimeIdentifier' 'candidate manifest') -cne 'win-x64' -or
        -not (Get-DuskFlowFenceRequiredBoolean $manifest 'selfContained' 'candidate manifest') -or
        (Get-DuskFlowFenceRequiredBoolean $manifest 'portable' 'candidate manifest') -or
        (Get-DuskFlowFenceRequiredBoolean $manifest 'arm64' 'candidate manifest') -or
        (Get-DuskFlowFenceRequiredString $manifest 'repositoryOwner' 'candidate manifest') -cne $RepositoryOwner -or
        (Get-DuskFlowFenceRequiredString $manifest 'repositoryName' 'candidate manifest') -cne $RepositoryName -or
        (Get-DuskFlowFenceRequiredString $manifest 'windowsX64AssetName' 'candidate manifest') -cne
            'DuskFlowFence-Setup-x64.exe' -or
        (Get-DuskFlowFenceRequiredString $manifest 'sourceCommit' 'candidate manifest') -cne
            $Source.SourceCommit) {
        throw 'Candidate manifest identity or fail-closed release fields are invalid.'
    }

    $sourceDescription = Get-DuskFlowFenceRequiredObject `
        $manifest 'source' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $sourceDescription `
        -Names @(
            'commit',
            'tag',
            'tagObject',
            'originUrl',
            'remoteTagObject',
            'remoteTagCommit',
            'dirty') `
        -Context 'candidate source'
    foreach ($field in @(
            @{ Name = 'commit'; Value = $Source.SourceCommit },
            @{ Name = 'tag'; Value = $Source.TagName },
            @{ Name = 'tagObject'; Value = $Source.TagObject },
            @{ Name = 'originUrl'; Value = $Source.OriginUrl },
            @{ Name = 'remoteTagObject'; Value = $Source.RemoteTagObject },
            @{ Name = 'remoteTagCommit'; Value = $Source.RemoteTagCommit })) {
        if (-not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $sourceDescription $field.Name 'candidate source'),
                [string]$field.Value,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Candidate source field $($field.Name) does not match the current formal source."
        }
    }
    if (Get-DuskFlowFenceRequiredBoolean $sourceDescription 'dirty' 'candidate source') {
        throw 'Candidate source must be recorded as clean.'
    }
    $sourceArchive = Get-DuskFlowFenceRequiredObject `
        $manifest 'sourceArchive' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $sourceArchive -Names @('path', 'size', 'sha256') `
        -Context 'candidate source archive'
    $sourceArchiveName = "DuskFlowFence-$Version-source.zip"
    $sourceArchivePath = Join-Path $candidateRoot $sourceArchiveName
    $sourceArchiveItem = Get-Item -LiteralPath $sourceArchivePath -Force
    if ((Get-DuskFlowFenceRequiredString $sourceArchive 'path' 'candidate source archive') -cne
            $sourceArchiveName -or
        (Get-DuskFlowFenceRequiredInteger $sourceArchive 'size' 'candidate source archive') -ne
            $sourceArchiveItem.Length -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $sourceArchive 'sha256' 'candidate source archive'),
            (Get-FileHash -LiteralPath $sourceArchivePath -Algorithm SHA256).Hash,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate corresponding-source archive does not match its descriptor.'
    }

    $runtimePacks = Get-DuskFlowFenceRequiredObject `
        $manifest 'runtimePacks' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $runtimePacks `
        -Names @('Microsoft.NETCore.App', 'Microsoft.WindowsDesktop.App') `
        -Context 'candidate runtime packs'
    if ((Get-DuskFlowFenceRequiredString $manifest 'sdkVersion' 'candidate manifest') -cne '10.0.301' -or
        (Get-DuskFlowFenceRequiredString $runtimePacks 'Microsoft.NETCore.App' 'candidate runtime packs') -cne '10.0.9' -or
        (Get-DuskFlowFenceRequiredString $runtimePacks 'Microsoft.WindowsDesktop.App' 'candidate runtime packs') -cne '10.0.9' -or
        (Get-DuskFlowFenceRequiredInteger $manifest 'auditedDepsFiles' 'candidate manifest') -le 0 -or
        (Get-DuskFlowFenceRequiredString `
                $manifest 'dotNetRuntimeThirdPartyNotice' 'candidate manifest') -cne
            'third-party/dotnet-runtime/THIRD-PARTY-NOTICES.TXT') {
        throw 'Candidate runtime provenance does not match the approved SDK and runtime packs.'
    }
    $runtimeNoticePath = Join-Path $candidateRoot `
        'third-party\dotnet-runtime\THIRD-PARTY-NOTICES.TXT'
    if (-not (Test-Path -LiteralPath $runtimeNoticePath -PathType Leaf) -or
        (Get-DuskFlowFenceRequiredString `
                $manifest 'dotNetRuntimeThirdPartyNoticeSha256' 'candidate manifest') -cne
            (Get-FileHash -LiteralPath $runtimeNoticePath -Algorithm SHA256).Hash) {
        throw 'Candidate runtime notice is missing or differs from its manifest hash.'
    }
    $candidateCreatedAt = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(
            (Get-DuskFlowFenceRequiredString `
                $manifest 'candidateCreatedAt' 'candidate manifest'),
            [ref]$candidateCreatedAt) -or
        $candidateCreatedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(10)) {
        throw 'Candidate creation timestamp is invalid or implausibly in the future.'
    }

    $actualCandidateInventory = @(Get-DuskFlowFencePayloadInventory `
        -PayloadRoot $candidateRoot | Where-Object {
            $_.path -cne 'candidate-manifest.json' -and
            $_.path -cne 'SHA256SUMS.txt'
        })
    $declaredCandidateInventory = @(Get-DuskFlowFenceRequiredArray `
        $manifest 'candidateInventory' 'candidate manifest')
    $actualCandidateDigest = Get-DuskFlowFencePayloadInventoryDigest `
        -Inventory $actualCandidateInventory
    if ($declaredCandidateInventory.Count -ne $actualCandidateInventory.Count -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString `
                $manifest 'candidateInventorySha256' 'candidate manifest'),
            $actualCandidateDigest,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate full-tree frozen inventory count or digest does not match.'
    }
    for ($index = 0; $index -lt $actualCandidateInventory.Count; $index++) {
        $actual = $actualCandidateInventory[$index]
        $declared = $declaredCandidateInventory[$index]
        Assert-DuskFlowFenceExactPropertySet `
            -Object $declared -Names @('path', 'size', 'sha256') `
            -Context 'candidate full-tree inventory'
        if ((Get-DuskFlowFenceRequiredString `
                    $declared 'path' 'candidate full-tree inventory') -cne $actual.path -or
            (Get-DuskFlowFenceRequiredInteger `
                    $declared 'size' 'candidate full-tree inventory') -ne $actual.size -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString `
                    $declared 'sha256' 'candidate full-tree inventory'),
                $actual.sha256,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Candidate full-tree inventory entry does not match: $($actual.path)"
        }
    }

    $payloadRoot = Join-Path $candidateRoot 'payload'
    $actualInventory = @(Get-DuskFlowFencePayloadInventory -PayloadRoot $payloadRoot)
    $actualDigest = Get-DuskFlowFencePayloadInventoryDigest -Inventory $actualInventory
    $declaredInventory = @(Get-DuskFlowFenceRequiredArray `
        $manifest 'payloadInventory' 'candidate manifest')
    if ($declaredInventory.Count -ne $actualInventory.Count -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $manifest 'payloadInventorySha256' 'candidate manifest'),
            $actualDigest,
            [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString `
                $manifest 'installerPayloadInventorySha256' 'candidate manifest'),
            $actualDigest,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate payload inventory count or digest does not match the frozen payload tree.'
    }
    for ($index = 0; $index -lt $actualInventory.Count; $index++) {
        $actual = $actualInventory[$index]
        $declared = $declaredInventory[$index]
        Assert-DuskFlowFenceExactPropertySet `
            -Object $declared -Names @('path', 'size', 'sha256') `
            -Context 'candidate payload inventory'
        if ((Get-DuskFlowFenceRequiredString $declared 'path' 'candidate payload inventory') -cne
                $actual.path -or
            (Get-DuskFlowFenceRequiredInteger $declared 'size' 'candidate payload inventory') -ne
                $actual.size -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $declared 'sha256' 'candidate payload inventory'),
                $actual.sha256,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Candidate payload inventory entry does not match: $($actual.path)"
        }
    }
    foreach ($requiredComponent in $DuskFlowFenceFormalPayloadComponents.Values) {
        if (@($actualInventory | Where-Object path -CEQ $requiredComponent).Count -ne 1) {
            throw "Candidate payload is missing required component: $requiredComponent"
        }
    }

    $evidenceToolRoot = Join-Path $candidateRoot 'tools\leak-testing'
    $actualToolInventory = @(Get-DuskFlowFencePayloadInventory `
        -PayloadRoot $evidenceToolRoot)
    $actualToolDigest = Get-DuskFlowFencePayloadInventoryDigest `
        -Inventory $actualToolInventory
    $declaredTool = Get-DuskFlowFenceRequiredObject `
        $manifest 'evidenceTool' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $declaredTool `
        -Names @(
            'path',
            'selfContained',
            'installed',
            'runtimePackVersion',
            'inventory',
            'inventorySha256') `
        -Context 'candidate evidence tool'
    $declaredToolInventory = @(Get-DuskFlowFenceRequiredArray `
        $declaredTool 'inventory' 'candidate evidence tool')
    if ((Get-DuskFlowFenceRequiredString $declaredTool 'path' 'candidate evidence tool') -cne
            'tools/leak-testing/DuskFlowFence.Tests.Leak.exe' -or
        -not (Get-DuskFlowFenceRequiredBoolean $declaredTool 'selfContained' 'candidate evidence tool') -or
        (Get-DuskFlowFenceRequiredBoolean $declaredTool 'installed' 'candidate evidence tool') -or
        (Get-DuskFlowFenceRequiredString $declaredTool 'runtimePackVersion' 'candidate evidence tool') -cne
            '10.0.9' -or
        $declaredToolInventory.Count -ne $actualToolInventory.Count -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $declaredTool 'inventorySha256' 'candidate evidence tool'),
            $actualToolDigest,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate evidence tool inventory or isolation declaration is invalid.'
    }
    for ($index = 0; $index -lt $actualToolInventory.Count; $index++) {
        $actual = $actualToolInventory[$index]
        $declared = $declaredToolInventory[$index]
        Assert-DuskFlowFenceExactPropertySet `
            -Object $declared -Names @('path', 'size', 'sha256') `
            -Context 'candidate tool inventory'
        if ((Get-DuskFlowFenceRequiredString $declared 'path' 'candidate tool inventory') -cne
                $actual.path -or
            (Get-DuskFlowFenceRequiredInteger $declared 'size' 'candidate tool inventory') -ne
                $actual.size -or
            -not [string]::Equals(
                (Get-DuskFlowFenceRequiredString $declared 'sha256' 'candidate tool inventory'),
                $actual.sha256,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Candidate evidence tool inventory mismatch: $($actual.path)"
        }
    }

    $signing = Get-DuskFlowFenceRequiredObject $manifest 'signing' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $signing `
        -Names @(
            'status',
            'certificateThumbprint',
            'signerSpkiSha256',
            'timestampUrl',
            'signedUninstaller',
            'uninstallerTemplate') `
        -Context 'candidate signing'
    $thumbprint = Get-DuskFlowFenceRequiredString $signing 'certificateThumbprint' 'candidate signing'
    $spkiPin = Get-DuskFlowFenceRequiredString $signing 'signerSpkiSha256' 'candidate signing'
    $timestampUri = $null
    if ((Get-DuskFlowFenceRequiredString $signing 'status' 'candidate signing') -cne
            'signed-and-verified' -or
        -not [string]::Equals(
            $thumbprint,
            $ExpectedSignerThumbprint,
            [StringComparison]::OrdinalIgnoreCase) -or
        $spkiPin -notmatch '^[A-F0-9]{64}$' -or
        -not (Get-DuskFlowFenceRequiredBoolean $signing 'signedUninstaller' 'candidate signing') -or
        -not [Uri]::TryCreate(
            (Get-DuskFlowFenceRequiredString $signing 'timestampUrl' 'candidate signing'),
            [UriKind]::Absolute,
            [ref]$timestampUri) -or
        $timestampUri.Scheme -cne 'https' -or
        -not [string]::IsNullOrEmpty($timestampUri.UserInfo)) {
        throw 'Candidate signing declaration is incomplete or uses the wrong certificate.'
    }

    foreach ($file in Get-ChildItem -LiteralPath $payloadRoot, $evidenceToolRoot -Recurse -File |
            Where-Object { $_.Name -like 'DuskFlowFence*.exe' -or $_.Name -like 'DuskFlowFence*.dll' }) {
        $signature = Assert-DuskFlowFenceAuthenticodeSignature `
            -Path $file.FullName `
            -ExpectedThumbprint $thumbprint `
            -RequireTimestamp
        $actualPin = Get-DuskFlowFenceCertificateSpkiSha256 `
            -Certificate $signature.SignerCertificate
        if (-not [string]::Equals(
                $actualPin,
                $spkiPin,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Candidate payload signer SPKI does not match: $($file.FullName)"
        }
    }

    $installer = Get-DuskFlowFenceRequiredObject $manifest 'installer' 'candidate manifest'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $installer -Names @('path', 'size', 'sha256') `
        -Context 'candidate installer'
    $installerPath = Join-Path $candidateRoot 'DuskFlowFence-Setup-x64.exe'
    $installerItem = Get-Item -LiteralPath $installerPath -Force
    if ((Get-DuskFlowFenceRequiredString $installer 'path' 'candidate installer') -cne
            'DuskFlowFence-Setup-x64.exe' -or
        (Get-DuskFlowFenceRequiredInteger $installer 'size' 'candidate installer') -ne
            $installerItem.Length -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $installer 'sha256' 'candidate installer'),
            (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate installer descriptor does not match the exact installer bytes.'
    }
    $installerSignature = Assert-DuskFlowFenceAuthenticodeSignature `
        -Path $installerPath -ExpectedThumbprint $thumbprint -RequireTimestamp
    if (-not [string]::Equals(
            (Get-DuskFlowFenceCertificateSpkiSha256 `
                -Certificate $installerSignature.SignerCertificate),
            $spkiPin,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate installer signer SPKI does not match the embedded update pin.'
    }

    $uninstaller = Get-DuskFlowFenceRequiredObject `
        $signing 'uninstallerTemplate' 'candidate signing'
    Assert-DuskFlowFenceExactPropertySet `
        -Object $uninstaller -Names @('path', 'size', 'sha256') `
        -Context 'candidate signed uninstaller template'
    $uninstallerRelative = Get-DuskFlowFenceRequiredString `
        $uninstaller 'path' 'candidate signed uninstaller template'
    if ($uninstallerRelative -notmatch '^signing-evidence/signed-uninstaller-[A-Fa-f0-9]+\.exe$') {
        throw 'Candidate signed-uninstaller evidence path is invalid.'
    }
    $uninstallerPath = Join-Path $candidateRoot $uninstallerRelative.Replace('/', '\')
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $uninstallerPath -AllowedRoot $candidateRoot)
    $uninstallerItem = Get-Item -LiteralPath $uninstallerPath -Force
    if ((Get-DuskFlowFenceRequiredInteger $uninstaller 'size' 'candidate signed uninstaller template') -ne
            $uninstallerItem.Length -or
        -not [string]::Equals(
            (Get-DuskFlowFenceRequiredString $uninstaller 'sha256' 'candidate signed uninstaller template'),
            (Get-FileHash -LiteralPath $uninstallerPath -Algorithm SHA256).Hash,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Candidate signed-uninstaller template descriptor does not match.'
    }
    [void](Assert-DuskFlowFenceAuthenticodeSignature `
        -Path $uninstallerPath -ExpectedThumbprint $thumbprint -RequireTimestamp)

    return [pscustomobject]@{
        Manifest = $manifest
        ManifestPath = $manifestPath
        ManifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
        CandidateDirectory = $candidateRoot
        PayloadRoot = $payloadRoot
        PayloadInventory = $actualInventory
        PayloadInventorySha256 = $actualDigest
        InstallerPath = $installerPath
        InstallerSha256 = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash
        SourceArchivePath = $sourceArchivePath
        SourceArchiveSha256 = (Get-FileHash -LiteralPath $sourceArchivePath -Algorithm SHA256).Hash
        SignerThumbprint = $thumbprint.ToUpperInvariant()
        SignerSpkiSha256 = $spkiPin.ToUpperInvariant()
    }
}

function Invoke-DuskFlowFenceAtomicDirectoryPromotion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $PreparedDirectory,
        [Parameter(Mandatory = $true)] [string] $FinalDirectory,
        [Parameter(Mandatory = $true)] [string] $AllowedRoot,
        [Parameter(Mandatory = $true)] [scriptblock] $Validate
    )

    $prepared = [IO.Path]::GetFullPath($PreparedDirectory)
    $final = [IO.Path]::GetFullPath($FinalDirectory)
    $allowed = [IO.Path]::GetFullPath($AllowedRoot)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $prepared -AllowedRoot $allowed)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $final -AllowedRoot $allowed -AllowMissing)
    if (Test-Path -LiteralPath $final) {
        throw "Refusing to replace an existing formal release: $final"
    }
    $finalParent = [IO.Path]::GetDirectoryName($final)
    if (-not (Test-Path -LiteralPath $finalParent -PathType Container)) {
        throw 'Atomic promotion requires the validated final parent to already exist.'
    }
    if (-not [string]::Equals(
            [IO.Path]::GetPathRoot($prepared),
            [IO.Path]::GetPathRoot($final),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Atomic promotion requires candidate and final directories on one volume.'
    }

    foreach ($entry in Get-ChildItem -LiteralPath $prepared -Recurse -Force) {
        if ($entry.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            -not [string]::IsNullOrWhiteSpace([string]$entry.LinkType)) {
            throw "Prepared release contains a reparse point or link: $($entry.FullName)"
        }
    }
    $validationResult = @(& $Validate $prepared)
    if ($validationResult.Count -ne 1 -or
        $validationResult[0] -isnot [bool] -or
        -not $validationResult[0]) {
        throw 'Atomic promotion validator must return exactly one Boolean true value.'
    }
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $prepared -AllowedRoot $allowed)
    [void](Assert-DuskFlowFencePathWithinRoot `
        -Path $finalParent -AllowedRoot $allowed)
    if (Test-Path -LiteralPath $final) {
        throw "Formal release path appeared during validation: $final"
    }
    [IO.Directory]::Move($prepared, $final)
    return $final
}
