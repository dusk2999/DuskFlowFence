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

# This intentionally does not compile or sign anything. A formal release must
# be the exact signed candidate that was exercised by the physical evidence
# matrix; Promote-Release.ps1 is the only supported formal-output writer.
$arguments = @{
    Version = $Version
    RepositoryOwner = $RepositoryOwner
    RepositoryName = $RepositoryName
    SignCertificateThumbprint = $SignCertificateThumbprint
    EvidenceManifestPath = $EvidenceManifestPath
}
if (-not [string]::IsNullOrWhiteSpace($CandidateDirectory)) {
    $arguments.CandidateDirectory = $CandidateDirectory
}
& (Join-Path $PSScriptRoot 'Promote-Release.ps1') @arguments
