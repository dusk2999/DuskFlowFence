[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $ArtifactsRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$version = '6.7.3'
$expectedSha256 = '9C73C3BAE7ED48D44112A0F48E66742C00090BDB5BEF71D9D3C056C66E97B732'
$expectedCompilerSha256 = '0A8757031B33777E4C9CBFFEE40F11A5062B36D25CBE144C1DB73B6102B80AD7'
$downloadUri = 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_3/innosetup-6.7.3.exe'
$artifactsFullPath = [IO.Path]::GetFullPath($ArtifactsRoot)
$downloadDirectory = Join-Path $artifactsFullPath '.downloads'
$toolDirectory = Join-Path $artifactsFullPath ".tools\innosetup-$version"
$downloadPath = Join-Path $downloadDirectory "innosetup-$version.exe"
$compilerPath = Join-Path $toolDirectory 'ISCC.exe'

New-Item -ItemType Directory -Force -Path $downloadDirectory, $toolDirectory | Out-Null

if (-not (Test-Path -LiteralPath $downloadPath -PathType Leaf)) {
    Write-Host "Downloading pinned Inno Setup $version from the immutable upstream release..."
    Invoke-WebRequest -Uri $downloadUri -OutFile $downloadPath -UseBasicParsing
}

$actualHash = (Get-FileHash -LiteralPath $downloadPath -Algorithm SHA256).Hash
if ($actualHash -ne $expectedSha256) {
    throw "Inno Setup download hash mismatch. Expected $expectedSha256, got $actualHash."
}

$signature = Get-AuthenticodeSignature -LiteralPath $downloadPath
if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid) {
    throw "Inno Setup download does not have a valid Authenticode signature: $($signature.Status)."
}

if ($null -eq $signature.SignerCertificate -or
    $signature.SignerCertificate.Subject -notmatch '(?i)CN=Pyrsys B\.V\.') {
    throw 'Inno Setup download signer is not the documented Pyrsys B.V. publisher.'
}

if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) {
    Write-Host "Installing Inno Setup $version into the repository-local tool cache..."
    $arguments = @(
        '/VERYSILENT'
        '/SUPPRESSMSGBOXES'
        '/NORESTART'
        '/SP-'
        '/PORTABLE=1'
        "/DIR=$toolDirectory"
    )
    $process = Start-Process -FilePath $downloadPath -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -ne 0) {
        throw "Inno Setup bootstrap returned exit code $($process.ExitCode)."
    }
}

if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) {
    throw "Inno Setup compiler was not created at $compilerPath."
}

$compilerHash = (Get-FileHash -LiteralPath $compilerPath -Algorithm SHA256).Hash
if ($compilerHash -ne $expectedCompilerSha256) {
    throw "Inno Setup compiler hash mismatch. Expected $expectedCompilerSha256, got $compilerHash."
}

$compilerSignature = Get-AuthenticodeSignature -LiteralPath $compilerPath
if ($compilerSignature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
    $null -eq $compilerSignature.SignerCertificate -or
    $compilerSignature.SignerCertificate.Subject -notmatch '(?i)CN=Pyrsys B\.V\.') {
    throw 'Inno Setup compiler is not validly signed by Pyrsys B.V.'
}

$compilerPath
