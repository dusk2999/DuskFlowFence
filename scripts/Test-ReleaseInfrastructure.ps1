[CmdletBinding()]
param(
    [string] $PayloadRoot,
    [string] $CandidateDirectory,
    [string] $ReleaseDirectory,
    [string] $LocalValidationDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installerPath = Join-Path $repositoryRoot 'installer\DuskFlowFence.iss'
$releaseScriptPath = Join-Path $repositoryRoot 'scripts\Build-Release.ps1'
$candidateScriptPath = Join-Path $repositoryRoot 'scripts\Build-ReleaseCandidate.ps1'
$promotionScriptPath = Join-Path $repositoryRoot 'scripts\Promote-Release.ps1'
$governanceScriptPath = Join-Path $repositoryRoot 'scripts\Release-Governance.ps1'
$localValidationScriptPath = Join-Path $repositoryRoot 'scripts\Build-LocalValidation.ps1'
$releaseCommonPath = Join-Path $repositoryRoot 'scripts\Release-Common.ps1'
$nugetConfigPath = Join-Path $repositoryRoot 'NuGet.Config'
$globalJsonPath = Join-Path $repositoryRoot 'global.json'
$readmePath = Join-Path $repositoryRoot 'README.md'
$maintenancePath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\WindowsServiceMaintenance.cs'
$serviceSnapshotPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\WindowsServiceConfigurationSnapshot.cs'
$serviceProductIdentityPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\WindowsServiceProductIdentity.cs'
$maintenanceCommandPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\MaintenanceCommand.cs'
$maintenanceProjectPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\DuskFlowFence.Maintenance.csproj'
$appProjectPath = Join-Path $repositoryRoot 'src\DuskFlowFence.App\DuskFlowFence.App.csproj'
$serviceProgramPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Service\Program.cs'
$serviceProjectPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Service\DuskFlowFence.Service.csproj'
$serviceBootstrapPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Service\ServiceHostBootstrap.cs'
$childSupervisorPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Service\Runtime\WindowsRestrictedChildProcessSupervisor.cs'
$serviceComponentLayoutPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Service\Runtime\ServiceComponentLayout.cs'
$maintenanceOrchestratorPath = Join-Path $repositoryRoot 'src\DuskFlowFence.Maintenance\MaintenanceOrchestrator.cs'
$leakApplicationPath = Join-Path $repositoryRoot 'tests\DuskFlowFence.Tests.Leak\LeakTestApplication.cs'
$leakOptionsPath = Join-Path $repositoryRoot 'tests\DuskFlowFence.Tests.Leak\LeakTestOptions.cs'
$updateVerifierPath = Join-Path $repositoryRoot 'src\DuskFlowFence.App\UpdatePackageAuthenticodeVerifier.cs'
$updateConfigurationPath = Join-Path $repositoryRoot 'src\DuskFlowFence.App\AppUpdateConfiguration.cs'
$singleInstanceGuardPath = Join-Path $repositoryRoot 'src\DuskFlowFence.App\SingleInstanceGuard.cs'
$serviceClientPath = Join-Path $repositoryRoot 'src\DuskFlowFence.App.Core\NamedPipeProtectionServiceClient.cs'
$securityPath = Join-Path $repositoryRoot 'SECURITY.md'
$thirdPartyPath = Join-Path $repositoryRoot 'THIRD-PARTY-NOTICES.md'
$dotNetMitLicensePath = Join-Path $repositoryRoot 'THIRD-PARTY-LICENSE-DOTNET-MIT.txt'
$innoSetupLicensePath = Join-Path $repositoryRoot 'THIRD-PARTY-LICENSE-INNO-SETUP.txt'
$installNotesPath = Join-Path $repositoryRoot 'installer\INSTALL-NOTES.txt'
$serviceSnapshotTestsPath = Join-Path $repositoryRoot 'tests\DuskFlowFence.Tests.Integration\Maintenance\WindowsServiceConfigurationSnapshotTests.cs'
$userGuidePath = Join-Path $repositoryRoot 'docs\duskflowfence\user-guide.zh-CN.md'
$assetName = 'DuskFlowFence-Setup-x64.exe'
$failures = [Collections.Generic.List[string]]::new()
. $releaseCommonPath
. $governanceScriptPath

function Assert-Match {
    param(
        [Parameter(Mandatory = $true)] [string] $Text,
        [Parameter(Mandatory = $true)] [string] $Pattern,
        [Parameter(Mandatory = $true)] [string] $Message
    )

    if ($Text -notmatch $Pattern) {
        $script:failures.Add($Message)
    }
}

function Assert-NotMatch {
    param(
        [Parameter(Mandatory = $true)] [string] $Text,
        [Parameter(Mandatory = $true)] [string] $Pattern,
        [Parameter(Mandatory = $true)] [string] $Message
    )

    if ($Text -match $Pattern) {
        $script:failures.Add($Message)
    }
}

function Get-PeMachine {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        try {
            if ($reader.ReadUInt16() -ne 0x5A4D) {
                throw "$Path is not a PE file."
            }

            $stream.Position = 0x3C
            $peOffset = $reader.ReadUInt32()
            $stream.Position = $peOffset
            if ($reader.ReadUInt32() -ne 0x00004550) {
                throw "$Path has an invalid PE signature."
            }

            return $reader.ReadUInt16()
        }
        finally {
            $reader.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Test-Sha256Manifest {
    param([Parameter(Mandatory = $true)] [string] $Directory)

    $manifestPath = Join-Path $Directory 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $script:failures.Add("SHA256SUMS.txt is missing from $Directory")
        return
    }

    $listedNames = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ($line -notmatch '^([A-F0-9]{64}) \*(.+)$') {
            $script:failures.Add("Invalid or unsafe SHA256SUMS line: $line")
            continue
        }

        $expectedHash = $Matches[1]
        $name = $Matches[2]
        $segments = @($name.Split('/'))
        if ([string]::IsNullOrWhiteSpace($name) -or
            $name.Contains('\') -or
            [IO.Path]::IsPathRooted($name) -or
            $segments -contains '' -or
            $segments -contains '.' -or
            $segments -contains '..' -or
            $name.Contains(':')) {
            $script:failures.Add("Invalid or unsafe SHA256SUMS path: $name")
            continue
        }
        if (-not $listedNames.Add($name)) {
            $script:failures.Add("Duplicate SHA256SUMS entry: $name")
            continue
        }

        $path = Join-Path $Directory $name.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $script:failures.Add("SHA256SUMS references a missing file: $name")
            continue
        }
        $actualHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        if ($actualHash -ne $expectedHash) {
            $script:failures.Add("SHA-256 mismatch: $name")
        }
    }

    foreach ($file in Get-ChildItem -LiteralPath $Directory -Recurse -File) {
        $relativePath = [IO.Path]::GetRelativePath($Directory, $file.FullName).Replace('\', '/')
        if ($relativePath -ne 'SHA256SUMS.txt' -and
            -not $listedNames.Contains($relativePath)) {
            $script:failures.Add("Output file is not covered by SHA256SUMS: $relativePath")
        }
    }
}

function Test-MarkdownRelativeLinks {
    param(
        [Parameter(Mandatory = $true)] [string] $MarkdownPath,
        [Parameter(Mandatory = $true)] [string] $AllowedRoot
    )

    if (-not (Test-Path -LiteralPath $MarkdownPath -PathType Leaf)) {
        $script:failures.Add("Markdown file is missing: $MarkdownPath")
        return
    }

    $fullAllowedRoot = [IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\')
    $allowedPrefix = $fullAllowedRoot + '\'
    $markdownDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($MarkdownPath))
    $text = Get-Content -LiteralPath $MarkdownPath -Raw
    foreach ($match in [regex]::Matches($text, '\[[^\]]+\]\((?<target>[^)]+)\)')) {
        $target = $match.Groups['target'].Value.Trim().Trim('<', '>')
        if ($target -match '^(?i:https?|mailto):' -or $target.StartsWith('#')) {
            continue
        }
        $pathPart = $target.Split('#')[0]
        if ([string]::IsNullOrWhiteSpace($pathPart) -or
            [IO.Path]::IsPathRooted($pathPart) -or
            $pathPart.Contains(':')) {
            $script:failures.Add("README contains an unsafe relative link: $target")
            continue
        }
        $resolved = [IO.Path]::GetFullPath(
            (Join-Path $markdownDirectory $pathPart.Replace('/', '\')))
        if (-not ($resolved.StartsWith($allowedPrefix, [StringComparison]::OrdinalIgnoreCase) -or
                [string]::Equals(
                    $resolved,
                    $fullAllowedRoot,
                    [StringComparison]::OrdinalIgnoreCase))) {
            $script:failures.Add("README link escapes its distribution root: $target")
            continue
        }
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            $script:failures.Add("README relative link is broken: $target")
        }
    }
}

foreach ($requiredFile in @(
        $installerPath,
        $releaseScriptPath,
        $candidateScriptPath,
        $promotionScriptPath,
        $governanceScriptPath,
        $localValidationScriptPath,
        $releaseCommonPath,
        $nugetConfigPath,
        $globalJsonPath,
        $readmePath,
        $maintenancePath,
        $serviceSnapshotPath,
        $serviceProductIdentityPath,
        $maintenanceCommandPath,
        $maintenanceProjectPath,
        $appProjectPath,
        $serviceProgramPath,
        $serviceProjectPath,
        $serviceBootstrapPath,
        $childSupervisorPath,
        $serviceComponentLayoutPath,
        $maintenanceOrchestratorPath,
        $leakApplicationPath,
        $leakOptionsPath,
        $updateVerifierPath,
            $updateConfigurationPath,
            $singleInstanceGuardPath,
            $serviceClientPath,
        $securityPath,
        $thirdPartyPath,
        $dotNetMitLicensePath,
        $innoSetupLicensePath,
        $installNotesPath,
        $serviceSnapshotTestsPath,
        $userGuidePath)) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        $failures.Add("Required release file is missing: $requiredFile")
    }
}

if ($failures.Count -eq 0) {
    $installer = Get-Content -LiteralPath $installerPath -Raw
    $releaseScript = Get-Content -LiteralPath $releaseScriptPath -Raw
    $candidateScript = Get-Content -LiteralPath $candidateScriptPath -Raw
    $promotionScript = Get-Content -LiteralPath $promotionScriptPath -Raw
    $governanceScript = Get-Content -LiteralPath $governanceScriptPath -Raw
    $localValidationScript = Get-Content -LiteralPath $localValidationScriptPath -Raw
    $releaseCommon = Get-Content -LiteralPath $releaseCommonPath -Raw
    $nugetConfig = Get-Content -LiteralPath $nugetConfigPath -Raw
    $readme = Get-Content -LiteralPath $readmePath -Raw
    $userGuide = Get-Content -LiteralPath $userGuidePath -Raw
    $maintenance = Get-Content -LiteralPath $maintenancePath -Raw
    $serviceSnapshot = Get-Content -LiteralPath $serviceSnapshotPath -Raw
    $serviceProductIdentity = Get-Content -LiteralPath $serviceProductIdentityPath -Raw
    $maintenanceCommand = Get-Content -LiteralPath $maintenanceCommandPath -Raw
    $maintenanceProject = Get-Content -LiteralPath $maintenanceProjectPath -Raw
    $appProject = Get-Content -LiteralPath $appProjectPath -Raw
    $serviceProgram = Get-Content -LiteralPath $serviceProgramPath -Raw
    $serviceProject = Get-Content -LiteralPath $serviceProjectPath -Raw
    $serviceBootstrap = Get-Content -LiteralPath $serviceBootstrapPath -Raw
    $childSupervisor = Get-Content -LiteralPath $childSupervisorPath -Raw
    $serviceComponentLayout = Get-Content -LiteralPath $serviceComponentLayoutPath -Raw
    $maintenanceOrchestrator = Get-Content -LiteralPath $maintenanceOrchestratorPath -Raw
    $leakApplication = Get-Content -LiteralPath $leakApplicationPath -Raw
    $leakOptions = Get-Content -LiteralPath $leakOptionsPath -Raw
    $updateVerifier = Get-Content -LiteralPath $updateVerifierPath -Raw
    $updateConfiguration = Get-Content -LiteralPath $updateConfigurationPath -Raw
    $singleInstanceGuard = Get-Content -LiteralPath $singleInstanceGuardPath -Raw
    $serviceClient = Get-Content -LiteralPath $serviceClientPath -Raw
    $thirdParty = Get-Content -LiteralPath $thirdPartyPath -Raw
    $dotNetMitLicense = Get-Content -LiteralPath $dotNetMitLicensePath -Raw
    $innoSetupLicense = Get-Content -LiteralPath $innoSetupLicensePath -Raw
    $installNotes = Get-Content -LiteralPath $installNotesPath -Raw
    $serviceSnapshotTests = Get-Content -LiteralPath $serviceSnapshotTestsPath -Raw
    $buildProperties = Get-Content -LiteralPath (Join-Path $repositoryRoot 'Directory.Build.props') -Raw
    $globalJson = Get-Content -LiteralPath $globalJsonPath -Raw | ConvertFrom-Json

    if ($globalJson.sdk.version -ne $DuskFlowFenceRequiredSdkVersion -or
        $globalJson.sdk.rollForward -ne 'disable' -or
        $globalJson.sdk.allowPrerelease -ne $false) {
        $failures.Add('global.json must select SDK 10.0.301 exactly with rollForward disabled and prerelease disabled.')
    }
    Test-MarkdownRelativeLinks -MarkdownPath $readmePath -AllowedRoot $repositoryRoot

    Assert-Match $installer '(?m)^PrivilegesRequired=admin$' 'Installer must require administrative privileges.'
    Assert-Match $installer '(?m)^ArchitecturesAllowed=x64os$' 'Installer must reject ARM64 and non-x64 systems.'
    Assert-Match $installer '(?m)^ArchitecturesInstallIn64BitMode=x64os$' 'Installer must use x64 installation mode.'
    Assert-Match $installer '(?m)^MinVersion=10\.0\.22000$' 'Installer must require Windows 11 or newer.'
    Assert-Match $installer '(?m)^AppMutex=Global\\DuskFlowFence\.AppRunning$' 'Setup/uninstall must wait for the fixed machine-wide App-running mutex.'
    Assert-Match $singleInstanceGuard '@"Global\\DuskFlowFence\.AppRunning"' 'App must hold the exact installer AppMutex for its full lifetime.'
    Assert-Match $installer '(?m)^OutputBaseFilename=DuskFlowFence-Setup-x64$' 'Installer asset name differs from the update contract.'
    Assert-Match $installer '(?m)^OutputBaseFilename=DuskFlowFence-Setup-x64-local-validation$' 'Local validation installers must not look like a publishable update asset.'
    Assert-Match $installer 'LOCAL-VALIDATION-NOTICE\.txt' 'Local validation installers must display the non-release and update-feed-disabled notice.'
    foreach ($distributedDocument in @(
            'SECURITY.md',
            'THIRD-PARTY-NOTICES.md',
            'THIRD-PARTY-LICENSE-DOTNET-MIT.txt',
            'THIRD-PARTY-LICENSE-INNO-SETUP.txt')) {
        Assert-Match $installer ([regex]::Escape("{#RepositoryRoot}\$distributedDocument")) "Installer does not distribute $distributedDocument."
        Assert-Match $candidateScript ([regex]::Escape("'$distributedDocument'")) "Release candidate does not distribute $distributedDocument."
        Assert-Match $promotionScript ([regex]::Escape("'$distributedDocument'")) "Formal promotion does not distribute $distributedDocument."
        Assert-Match $localValidationScript ([regex]::Escape("'$distributedDocument'")) "Local validation does not distribute $distributedDocument."
    }
    Assert-Match $installer ([regex]::Escape('{#RepositoryRoot}\docs\duskflowfence\*.md')) 'Installer must distribute the Chinese user guide and linked DuskFlowFence documentation.'
    Assert-Match $installer ([regex]::Escape('{#PayloadRoot}\third-party\dotnet-runtime\THIRD-PARTY-NOTICES.TXT')) 'Installer must distribute the original notice from the actual .NET runtime pack.'
    Assert-NotMatch $installer '(?i)tools\\leak-testing|DuskFlowFence\.Tests\.Leak' 'The Leak CLI must remain a non-installed local-validation tool.'
    Assert-Match $readme 'docs/duskflowfence/user-guide\.zh-CN\.md' 'README must link to the Chinese user guide.'
    foreach ($documentRelativePath in $DuskFlowFenceReleaseDocumentRelativePaths) {
        Assert-Match $releaseCommon ([regex]::Escape("'$documentRelativePath'")) "Release document list is missing $documentRelativePath."
    }
    Assert-Match $userGuide 'DuskFlowFence\.Tests\.Leak\.exe' 'Chinese user guide must document the separately published Leak CLI.'
    Assert-Match $userGuide '--build-manifest' 'Chinese user guide must bind leak evidence to its build manifest.'
    Assert-Match $userGuide '--payload-root' 'Chinese user guide must bind leak evidence to the six-component payload.'
    Assert-Match $userGuide '--v2rayn-exe' 'Chinese user guide must record v2rayN provenance.'
    Assert-Match $userGuide '--core-exe' 'Chinese user guide must record core provenance.'
    Assert-Match $userGuide '--core-kind' 'Chinese user guide must record the core kind.'
    Assert-Match $installNotes '(?s)本机管理员.*内核驱动.*不在.*威胁模型' 'Install notes must disclose the local-administrator and kernel threat-model boundary.'
    Assert-Match $installNotes '(?s)终止服务.*禁用服务恢复.*阻止服务重新启动.*无法保证自动恢复' 'Install notes must disclose the hostile-administrator recovery limitation.'
    Assert-Match $thirdParty 'Microsoft\.Win32\.SystemEvents' 'Third-party notices must list Microsoft.Win32.SystemEvents.'
    Assert-Match $thirdParty 'THIRD-PARTY-LICENSE-DOTNET-MIT\.txt' 'Third-party notices must point to the redistributed .NET/Microsoft MIT text.'
    Assert-Match $thirdParty 'THIRD-PARTY-LICENSE-INNO-SETUP\.txt' 'Third-party notices must point to the redistributed Inno Setup text.'
    Assert-Match $thirdParty 'third-party/dotnet-runtime/THIRD-PARTY-NOTICES\.TXT' 'Third-party notices must explain the original runtime-pack notice location.'
    Assert-Match $thirdParty 'actual approved Microsoft\.NETCore\.App win-x64 runtime pack' 'Third-party notices must identify the original runtime-pack notice source.'
    Assert-Match $dotNetMitLicense 'Copyright \(c\) \.NET Foundation and Contributors' 'The redistributed .NET/Microsoft MIT license text is incomplete.'
    Assert-Match $dotNetMitLicense 'Permission is hereby granted, free of charge' 'The redistributed .NET/Microsoft MIT grant is missing.'
    Assert-Match $innoSetupLicense 'Copyright \(C\) 1997-2026 Jordan Russell' 'The redistributed Inno Setup copyright is missing.'
    Assert-Match $innoSetupLicense 'Permission is granted to anyone to use this software for any purpose' 'The redistributed Inno Setup grant is missing.'
    Assert-Match $installer '(?s)function PrepareToInstall.*service-stop.*安装或升级已阻止' 'Upgrade must stop the service and fail closed before mutation.'
    $prepareMatch = [regex]::Match(
        $installer,
        '(?s)function PrepareToInstall\(.*?^end;',
        [Text.RegularExpressions.RegexOptions]::Multiline)
    if (-not $prepareMatch.Success) {
        $failures.Add('Could not inspect PrepareToInstall rollback eligibility.')
    }
    else {
        $prepareBody = $prepareMatch.Value
        $preparedAssignments = [regex]::Matches($prepareBody, 'PreparedForInstall\s*:=\s*True\s*;')
        $queryIndex = $prepareBody.IndexOf("'service-exists '", [StringComparison]::Ordinal)
        $snapshotIndex = $prepareBody.IndexOf("'service-snapshot --snapshot-file", [StringComparison]::Ordinal)
        $stopIndex = $prepareBody.IndexOf("'service-stop ", [StringComparison]::Ordinal)
        $preparedIndex = $prepareBody.IndexOf('PreparedForInstall := True;', [StringComparison]::Ordinal)
        $existingRollbackAssignments = [regex]::Matches(
            $prepareBody,
            'ExistingServiceRollbackRequired\s*:=\s*True\s*;')
        $existingRollbackIndex = $prepareBody.IndexOf(
            'ExistingServiceRollbackRequired := True;',
            [StringComparison]::Ordinal)
        if ($preparedAssignments.Count -ne 1 -or
            $existingRollbackAssignments.Count -ne 1 -or
            $queryIndex -lt 0 -or
            $snapshotIndex -lt 0 -or
            $stopIndex -lt 0 -or
            $snapshotIndex -le $queryIndex -or
            $stopIndex -le $snapshotIndex -or
            $existingRollbackIndex -le $snapshotIndex -or
            $existingRollbackIndex -ge $stopIndex -or
            $preparedIndex -le $queryIndex -or
            $preparedIndex -le $stopIndex) {
            $failures.Add(
                'PrepareToInstall does not arm existing-service snapshot rollback after durable capture and before service-stop.')
        }

        foreach ($failureGate in @(
                'if not RunMaintenance(TempMaintenancePath,',
                'else if ResultCode = 3 then',
                'if HadExistingService then')) {
            if ($prepareBody.IndexOf($failureGate, [StringComparison]::Ordinal) -lt 0) {
                $failures.Add("PrepareToInstall is missing the rollback eligibility gate: $failureGate")
            }
        }
    }

    # Existing-service rollback is armed immediately after a durable snapshot,
    # because service-stop itself may partially mutate state before failing.
    $rollbackEligibilityCases = @(
        @{ Name = 'query launch failure'; QueryLaunched = $false; QueryCode = 0; SnapshotSucceeded = $true; StopSucceeded = $true; Expected = $false },
        @{ Name = 'query error'; QueryLaunched = $true; QueryCode = 70; SnapshotSucceeded = $true; StopSucceeded = $true; Expected = $false },
        @{ Name = 'existing service snapshot failure'; QueryLaunched = $true; QueryCode = 0; SnapshotSucceeded = $false; StopSucceeded = $true; Expected = $false },
        @{ Name = 'existing service stop failure'; QueryLaunched = $true; QueryCode = 0; SnapshotSucceeded = $true; StopSucceeded = $false; Expected = $true },
        @{ Name = 'service absent'; QueryLaunched = $true; QueryCode = 3; SnapshotSucceeded = $false; StopSucceeded = $false; Expected = $false },
        @{ Name = 'existing service stopped'; QueryLaunched = $true; QueryCode = 0; SnapshotSucceeded = $true; StopSucceeded = $true; Expected = $true }
    )
    foreach ($case in $rollbackEligibilityCases) {
        $queryConclusive = $case.QueryLaunched -and $case.QueryCode -in @(0, 3)
        $actual = $queryConclusive -and $case.QueryCode -eq 0 -and
            $case.SnapshotSucceeded
        if ($actual -ne $case.Expected) {
            $failures.Add("Rollback eligibility truth table failed: $($case.Name).")
        }
    }
    $initializeUninstall = [regex]::Match(
        $installer,
        '(?s)function InitializeUninstall.*?^end;',
        [Text.RegularExpressions.RegexOptions]::Multiline).Value
    Assert-NotMatch $initializeUninstall 'service-stop|service-delete' 'InitializeUninstall runs before confirmation and must have no service mutation.'
    $uninstallStep = [regex]::Match(
        $installer,
        '(?s)procedure CurUninstallStepChanged.*?^end;',
        [Text.RegularExpressions.RegexOptions]::Multiline).Value
    $uninstallStopIndex = $uninstallStep.IndexOf("'service-stop ", [StringComparison]::Ordinal)
    $uninstallDeleteIndex = $uninstallStep.IndexOf("'service-delete ", [StringComparison]::Ordinal)
    if ($uninstallStopIndex -lt 0 -or $uninstallDeleteIndex -le $uninstallStopIndex -or
        [regex]::Matches($uninstallStep, 'Abort\s*;').Count -lt 2) {
        $failures.Add('usUninstall must service-stop then service-delete, and Abort on either failure.')
    }
    Assert-Match $installer '(?s)procedure ConfigureAndStartService.*service-install.*ServiceConfigurationAttempted\s*:=\s*True.*RunMaintenance' 'Rollback may delete a new service only after service configuration was actually attempted.'
    Assert-Match $installer '(?s)procedure DeinitializeSetup.*else if ServiceConfigurationAttempted then.*service-delete' 'A pre-service file-copy failure must not delete an externally created service.'
    Assert-Match $installer '(?s)procedure DeinitializeSetup.*if FileExists\(TempMaintenancePath\) then.*HelperPath := TempMaintenancePath' 'Rollback must prefer the pre-mutation single-file maintenance helper.'
    Assert-Match $installer '(?s)procedure DeinitializeSetup.*if HadExistingService then.*service-restore-config --snapshot-file.*ResultCode <> 0.*ReportRollbackFailure' 'An existing service must use verified configuration restore, and rollback failure must be surfaced.'
    Assert-NotMatch $installer '(?s)if HadExistingService then(?:(?!else if).)*PreparedForInstall' 'Existing-service rollback must not be skipped when PrepareToInstall returns after a stop failure.'
    Assert-Match $installer '(?s)service-delete --service-binary.*InstalledServiceBinaryPath' 'Service deletion must carry this installation binary identity into Maintenance.'
    Assert-Match $installer '(?s)procedure ReportRollbackFailure.*SaveStringToFile.*SuppressibleMsgBox' 'SCM rollback failure must be persisted and shown explicitly.'
    Assert-NotMatch $installer '(?s)procedure DeinitializeSetup(?:(?!^end;).)*service-start' 'Setup rollback must not merely restart an existing service without restoring its SCM configuration.'
    Assert-NotMatch $installer '(?im)CurrentVersion\\Run|\[Registry\]' 'Installer must not create application startup registry entries.'
    Assert-NotMatch $installer '(?i)v2rayN|subscription|node data' 'Installer must not target external proxy applications or their data.'

    foreach ($payloadName in @('App', 'Service', 'CoreShim', 'DnsBroker', 'DirectRelay', 'Maintenance')) {
        Assert-Match $installer ([regex]::Escape("{#PayloadRoot}\$payloadName\*")) "Installer is missing the $payloadName payload."
        Assert-Match $installer ([regex]::Escape("DestDir: `"{app}\$payloadName`"")) "Installer does not preserve the sibling $payloadName directory layout."
    }

    Assert-Match $serviceProgram 'Environment\.ProcessPath' 'Service must derive its own installed executable identity from the OS process path.'
    Assert-Match $serviceProgram 'ServiceComponentLayout\.Create\(processPath, baseDirectory\)' 'Service must derive durable component identities before recovery through ServiceComponentLayout.'
    Assert-Match $serviceComponentLayout 'Directory\.GetParent\(normalizedBase\)' 'ServiceComponentLayout must derive the installation root from its Service directory.'
    foreach ($componentName in @('App', 'CoreShim', 'DnsBroker', 'DirectRelay')) {
        Assert-Match $serviceComponentLayout ([regex]::Escape("Component(`"$componentName`"")) "ServiceComponentLayout does not resolve the installed $componentName sibling directory."
    }
    Assert-Match $serviceComponentLayout 'FileAttributes\.ReparsePoint' 'Service component preflight must reject reparse-point executables.'
    Assert-Match $serviceProgram '(?s)WorkerStartupSequence\.RunAsync\(.*componentLayout\.ValidateRuntimeComponents\(\)' 'Service must defer component filesystem validation until the explicit post-recovery preflight.'

    Assert-Match $maintenance 'ServiceName = "DuskFlowFence"' 'Maintenance helper must use the fixed DuskFlowFence service name.'
    Assert-Match $maintenance '"start=",\s*"auto"' 'Service must be configured for automatic start.'
    Assert-Match $maintenance '"obj=",\s*"LocalSystem"' 'Service must run as LocalSystem.'
    Assert-Match $maintenance 'restart/0/restart/10000/restart/60000' 'SCM recovery actions must be immediate, short-delay, then bounded backoff.'
    Assert-Match $maintenance '(?s)InstallOrUpdateAsync\(.*await StartAsync\(timeout\)' 'Service installation must not report success until the service reaches Running.'
    Assert-Match $maintenance '(?s)StartAsync\(TimeSpan timeout\).*WaitForStatus\(ServiceControllerStatus\.Running, timeout\).*Status != ServiceControllerStatus\.Running' 'Service start must wait for and verify the Running state.'
    Assert-Match $maintenance 'controller\.Stop\(\)' 'Service shutdown must use a normal SCM stop request.'
    Assert-NotMatch $maintenance '(?i)Kill\(|taskkill|TerminateProcess' 'Maintenance helper must never force-kill the service.'
    Assert-Match $maintenanceCommand '(?s)case "service-stop":(?:(?!case ").)*StopRestoreAndVerifyCleanForSetupAsync\(timeout\)' 'Installer service-stop must restore and verify clean after the normal SCM stop.'
    Assert-Match $maintenanceCommand '(?s)case "service-install":(?:(?!case ").)*InstallOrUpdateAsync\((?:(?!case ").)*return SetupMaintenanceExitCodes\.Success' 'Installer service-install may report success only after InstallOrUpdateAsync starts and verifies the service.'
    Assert-Match $maintenanceCommand '(?s)case "service-delete":(?:(?!case ").)*CaptureRecoverableConfiguration.*StopRestoreAndVerifyCleanForSetupAsync\(timeout\)(?:(?!case ").)*DeleteStoppedAsync\(' 'Installer service-delete must verify product ownership, restore clean, and then delete the stopped service.'
    Assert-Match $maintenanceCommand '(?s)case "service-snapshot":(?:(?!case ").)*CaptureRecoverableConfiguration.*WindowsServiceConfigurationSnapshotStore\.WriteNew' 'Upgrade preparation must persist a recoverable SCM snapshot before stopping the service.'
    Assert-Match $maintenanceCommand '(?s)case "service-stop":(?:(?!case ").)*SnapshotStore\.Read.*StopRestoreAndVerifyCleanForSetupAsync.*VerifyConfiguration' 'Upgrade preparation must re-read and verify the SCM snapshot after stopping the service.'
    Assert-Match $maintenanceCommand '(?s)case "service-restore-config":(?:(?!case ").)*StopRestoreAndVerifyCleanForSetupAsync.*RestoreConfigurationAndRuntimeAsync' 'Existing-service rollback must restore networking before SCM configuration and runtime state.'
    foreach ($nativeScmApi in @(
            'QueryServiceConfig\(',
            'QueryServiceConfig2\(',
            'ChangeServiceConfig\(',
            'ChangeServiceConfig2\(')) {
        Assert-Match $maintenance $nativeScmApi "Maintenance is missing native SCM API $nativeScmApi."
    }
    Assert-NotMatch $maintenance '(?i)RunSc\(\s*"(?:qc|qdescription|qfailure|qfailureflag)"' 'SCM snapshots must not parse localized sc.exe query output.'
    foreach ($snapshotField in @(
            'BinaryPath',
            'ServiceType',
            'StartType',
            'ErrorControl',
            'AccountName',
            'DisplayName',
            'Description',
            'Dependencies',
            'DelayedAutoStart',
            'FailureActions',
            'FailureActionsOnNonCrashFailures',
            'WasRunning')) {
        Assert-Match $serviceSnapshot $snapshotField "SCM rollback snapshot is missing $snapshotField."
    }
    Assert-Match $serviceSnapshot 'FileMode\.CreateNew' 'SCM rollback snapshot creation must reject a pre-existing file.'
    Assert-Match $serviceSnapshot 'FileAttributes\.ReparsePoint' 'SCM rollback snapshots must reject reparse points.'
    Assert-Match $serviceSnapshot 'FixedTimeEquals' 'SCM rollback snapshots must verify their payload digest.'
    Assert-Match $serviceSnapshot 'SetAccessRuleProtection\(isProtected: true' 'SCM rollback snapshots must use a protected ACL.'
    Assert-Match $serviceSnapshotTests 'SerializerRoundTripPreservesEveryRestorableScmField' 'SCM snapshot serialization round-trip coverage is missing.'
    Assert-Match $serviceSnapshotTests 'RollbackTruthTableNeverDeletesAnExistingService' 'SCM setup rollback truth-table coverage is missing.'
    Assert-Match $maintenance '(?s)InstallOrUpdateAsync\(.*if \(Exists\(\)\).*CaptureRecoverableConfiguration\(\).*RunSc' 'Existing-service installation must verify DuskFlowFence product ownership before sc config.'
    Assert-Match $maintenance '(?s)DeleteStoppedAsync\(.*VerifyMatchesExpectedExecutable.*RunSc\("delete"' 'Service deletion must verify the exact owned installation before sc delete.'
    Assert-Match $maintenanceCommand '(?s)case "service-stop":(?:(?!case ").)*CaptureRecoverableConfiguration.*StopRestoreAndVerifyCleanForSetupAsync' 'A same-name service must pass product ownership verification before setup stops it.'
    foreach ($identityMarker in @(
            'DuskFlowFence\.Service\.exe',
            'DuskFlowFence\.Maintenance\.exe',
            'DuskFlowFence contributors',
            'DuskFlowFence\.Service\.dll',
            'FileAttributes\.ReparsePoint')) {
        Assert-Match $serviceProductIdentity $identityMarker "Service product ownership is missing marker $identityMarker."
    }
    Assert-Match $serviceProductIdentity 'TryParseExecutablePath' 'Service product ownership must reject ambiguous SCM binary commands.'
    Assert-Match $serviceSnapshotTests 'ProductIdentityParserRejectsArgumentsAndAcceptsOldInstallRoot' 'Service ownership parser/layout coverage is missing.'
    Assert-Match $serviceSnapshotTests 'ProductIdentityMetadataRequiresEveryDuskFlowFenceMarker' 'Service product metadata coverage is missing.'
    Assert-Match $maintenanceProject 'Condition="[^"]*DuskFlowFenceReleaseBuild[^"]*"' 'Maintenance single-file settings must be limited to release payload builds.'
    Assert-Match $maintenanceProject '<SelfContained>true</SelfContained>' 'Maintenance release payload must be self-contained.'
    Assert-Match $maintenanceProject '<PublishSingleFile>true</PublishSingleFile>' 'Maintenance release payload must be a single executable for Inno temporary extraction.'
    Assert-Match $maintenanceProject '<IncludeNativeLibrariesForSelfExtract>true</IncludeNativeLibrariesForSelfExtract>' 'Maintenance single-file payload must include native runtime libraries.'

    Assert-Match $candidateScript 'DuskFlowFenceWindowsX64AssetName=\$assetName' 'Release candidate publish must embed the exact update asset name.'
    Assert-Match $appProject 'AssemblyMetadata Include="DuskFlowFence\.RepositoryOwner"' 'App release metadata must include the explicit repository owner.'
    Assert-Match $appProject 'AssemblyMetadata Include="DuskFlowFence\.RepositoryName"' 'App release metadata must include the explicit repository name.'
    Assert-Match $appProject 'AssemblyMetadata Include="DuskFlowFence\.WindowsX64AssetName"' 'App release metadata must include the stable Windows x64 asset name.'
    Assert-Match $appProject 'AssemblyMetadata Include="DuskFlowFence\.UpdateSignerSpkiSha256"' 'App release metadata must include the expected update signer SPKI SHA-256.'
    Assert-Match $appProject "DuskFlowFenceWindowsX64AssetName\)' != 'DuskFlowFence-Setup-x64\.exe'" 'App release metadata must reject any different Windows x64 update asset name.'
    Assert-Match $appProject 'DuskFlowFenceUpdateSignerSpkiSha256.*\^\[A-Fa-f0-9\]\{64\}\$' 'App release metadata must reject an invalid signer SPKI SHA-256 pin.'
    Assert-Match $candidateScript "--self-contained" 'Release candidate must publish self-contained applications.'
    Assert-Match $candidateScript "win-x64" 'Release candidate must target win-x64.'
    Assert-Match $candidateScript '\. \(Join-Path \$PSScriptRoot ''Release-Common\.ps1''\)' 'Release candidate must load the shared SDK/runtime compliance policy.'
    Assert-Match $candidateScript '\. \(Join-Path \$PSScriptRoot ''Release-Governance\.ps1''\)' 'Release candidate must load the formal source, signing, and atomic-output governance policy.'
    Assert-Match $promotionScript '\. \(Join-Path \$PSScriptRoot ''Release-Governance\.ps1''\)' 'Formal promotion must load the shared governance policy.'
    Assert-Match $releaseScript 'Promote-Release\.ps1' 'Build-Release must be a promotion-only compatibility wrapper.'
    Assert-NotMatch $releaseScript '(?i)dotnet|signtool|iscc|SignToolPath|AllowDirty' 'Build-Release wrapper must never rebuild, sign, or permit dirty sources.'
    Assert-Match $localValidationScript '\. \(Join-Path \$PSScriptRoot ''Release-Common\.ps1''\)' 'Local validation must load the shared SDK/runtime compliance policy.'
    Assert-Match $releaseCommon "DuskFlowFenceRequiredSdkVersion = '10\.0\.301'" 'Shared release policy must require SDK 10.0.301.'
    Assert-Match $releaseCommon "DuskFlowFenceApprovedRuntimePackVersion = '10\.0\.9'" 'Shared release policy must pin the reviewed runtime pack 10.0.9.'
    Assert-Match $releaseCommon 'function Get-DuskFlowFenceRuntimePackAudit' 'Shared release policy must parse published deps.json files.'
    Assert-Match $releaseCommon 'Microsoft\.NETCore\.App\.Runtime\.win-x64' 'Shared runtime audit must enforce Microsoft.NETCore.App win-x64.'
    Assert-Match $releaseCommon 'Microsoft\.WindowsDesktop\.App runtime pack' 'Shared runtime audit must enforce Microsoft.WindowsDesktop.App win-x64.'
    Assert-Match $releaseCommon 'function Copy-DuskFlowFenceRuntimeNotice' 'Shared release policy must copy the original runtime notice.'
    Assert-Match $releaseCommon 'function Write-DuskFlowFenceSha256Manifest' 'Shared release policy must generate recursive SHA-256 coverage.'
    Assert-Match $releaseCommon 'function Resolve-DuskFlowFenceDotNet' 'Shared release policy must resolve the required SDK from the user-local host or PATH.'
    Assert-Match $candidateScript 'Assert-DuskFlowFenceDotNetSdk' 'Release candidate must verify the selected SDK.'
    Assert-Match $promotionScript 'Assert-DuskFlowFenceDotNetSdk' 'Formal promotion must verify the selected SDK.'
    Assert-Match $localValidationScript 'Assert-DuskFlowFenceDotNetSdk' 'Local validation must verify the selected SDK.'
    Assert-Match $candidateScript 'RuntimeFrameworkVersion=\$DuskFlowFenceApprovedRuntimePackVersion' 'Release candidate must publish the approved runtime pack.'
    Assert-Match $localValidationScript 'RuntimeFrameworkVersion=\$DuskFlowFenceApprovedRuntimePackVersion' 'Local validation must publish the approved runtime pack.'
    Assert-Match $candidateScript 'Get-DuskFlowFenceRuntimePackAudit' 'Release candidate must audit every published deps.json.'
    Assert-Match $localValidationScript 'Get-DuskFlowFenceRuntimePackAudit' 'Local validation must audit every published deps.json.'
    Assert-Match $candidateScript 'Assert-DuskFlowFenceNoVulnerablePackages' 'Release candidate must run the NuGet vulnerability gate.'
    Assert-Match $candidateScript '(?s)\$script:dotNetPath list DuskFlowFence\.sln package.*--vulnerable.*--include-transitive.*--format json' 'Release candidate vulnerability gate must cover direct and transitive NuGet dependencies with machine-readable output.'
    Assert-Match $candidateScript 'dotNetRuntimeThirdPartyNoticeSha256' 'Candidate manifest must record the original runtime notice SHA-256.'
    Assert-Match $promotionScript 'dotNetRuntimeThirdPartyNoticeSha256' 'Formal manifest must record the original runtime notice SHA-256.'
    Assert-Match $localValidationScript 'dotNetRuntimeThirdPartyNoticeSha256' 'Local validation manifest must record the original runtime notice SHA-256.'
    Assert-NotMatch $candidateScript '(?i)AllowDirty' 'Release candidate must have no dirty-worktree escape hatch.'
    Assert-NotMatch $promotionScript '(?i)AllowDirty' 'Formal promotion must have no dirty-worktree escape hatch.'
    Assert-Match $candidateScript "(?s)'format', 'DuskFlowFence\.sln'.*'--verify-no-changes'.*'--no-restore'" 'Release candidate must enforce the documented dotnet format verification gate.'
    Assert-Match $candidateScript 'tests\\DuskFlowFence\.Tests\.Unit\\DuskFlowFence\.Tests\.Unit\.csproj' 'Release candidate must run the Unit suite separately.'
    Assert-Match $candidateScript 'tests\\DuskFlowFence\.Tests\.Integration\\DuskFlowFence\.Tests\.Integration\.csproj' 'Release candidate must run the Integration suite separately.'
    Assert-Match $candidateScript 'trx;LogFileName=unit\.trx' 'Release candidate must emit a Unit TRX file.'
    Assert-Match $candidateScript 'trx;LogFileName=integration\.trx' 'Release candidate must emit an Integration TRX file.'
    Assert-Match $candidateScript '(?s)function Assert-DuskFlowFenceTrxComplete.*notExecuted.*skipped.*inconclusive.*total -ne \$values\.executed' 'Release candidate must fail closed on skipped, inconclusive, or unexecuted tests.'
    Assert-NotMatch $candidateScript "'test', 'DuskFlowFence\.sln'" 'Release candidate must not hide per-suite skipped tests behind a solution-wide test invocation.'
    Assert-Match $candidateScript '(?s)\[Parameter\(Mandatory = \$true\)\]\s*\[string\]\s*\$SignToolPath.*\[Parameter\(Mandatory = \$true\)\]\s*\[string\]\s*\$SignCertificateThumbprint.*\[Parameter\(Mandatory = \$true\)\]\s*\[string\]\s*\$SignTimestampUrl' 'Candidate signing tool, certificate, and timestamp inputs must all be mandatory.'
    Assert-Match $governanceScript "Thumbprint -notmatch '\^\[A-Fa-f0-9\]\{40\}\$'" 'The formal signer selector must require exactly 40 hexadecimal characters.'
    Assert-Match $governanceScript 'credential-free HTTPS timestamp URL' 'Formal signing must require a credential-free HTTPS timestamp service.'
    Assert-Match $candidateScript 'signtool verify /pa /all /tw|SignToolPath verify /pa /all /tw' 'Candidate binaries and installer must pass timestamp-aware Authenticode verification.'
    Assert-Match $candidateScript '/DSignedRelease=1' 'Candidate installer must compile the signed Inno flavor.'
    Assert-Match $candidateScript '/SDuskFlowFenceAuthenticode=' 'Candidate build must pass a named SignTool command to Inno Setup.'
    Assert-Match $installer '(?m)^SignTool=DuskFlowFenceAuthenticode$' 'Formal Inno builds must sign setup output with the configured SignTool.'
    Assert-Match $installer '(?m)^SignedUninstaller=yes$' 'Formal Inno builds must embed a signed uninstaller.'
    Assert-Match $installer '(?m)^SignedUninstallerDir=\{#SignedUninstallerDir\}$' 'Formal Inno builds must retain signed-uninstaller evidence.'
    Assert-Match $candidateScript 'DuskFlowFenceUpdateSignerSpkiSha256=\$\(\$certificate\.SpkiSha256\)' 'Release candidate must embed the signer SPKI pin used by update verification.'
    Assert-Match $nugetConfig '(?s)<packageSources>\s*<clear\s*/>\s*<add key="nuget\.org" value="https://api\.nuget\.org/v3/index\.json" protocolVersion="3"\s*/>' 'NuGet.Config must clear inherited feeds and use the official HTTPS v3 feed.'
    Assert-Match $candidateScript '''--configfile'', \$nugetConfigPath, ''--packages'', \$nugetPackagesRoot' 'Tagged candidate restore must use the archived NuGet.Config and a candidate-local package cache.'
    Assert-NotMatch $candidateScript '(?i)AcceptEula|wix7' 'Default release candidate pipeline must not accept or pass a WiX EULA.'
    Assert-NotMatch $candidateScript '(?i)runtimeidentifier\s*=\s*arm64|\-r\s+win-arm64' 'Release candidate must not build ARM64.'

    Assert-Match $governanceScript 'function Assert-DuskFlowFenceFormalSource' 'Formal governance must expose one exact source-provenance gate.'
    Assert-Match $governanceScript "'ls-remote', '--exit-code', '--tags', 'origin'" 'Formal governance must inspect the exact pushed origin tag object.'
    Assert-Match $governanceScript '''cat-file'', ''-t'', "refs/tags/\$tagName"' 'Formal governance must require an annotated local release tag object.'
    Assert-Match $governanceScript 'RemoteTagObject' 'Formal provenance must retain the remote tag object identity.'
    Assert-Match $candidateScript 'git -C \$repositoryRoot archive --format=tar' 'Candidate build must compile an archive of the exact tagged commit.'
    Assert-Match $candidateScript 'sourceArchiveName = "DuskFlowFence-\$Version-source\.zip"' 'Candidate must preserve corresponding source from the exact tag.'
    Assert-Match $candidateScript 'schemaVersion = 2' 'Candidate manifest must use schema v2.'
    Assert-Match $candidateScript 'payloadInventorySha256 = \$payloadDigest' 'Candidate must freeze the complete payload inventory digest.'
    Assert-Match $candidateScript 'candidateInventorySha256 = \$candidateInventoryDigest' 'Candidate manifest must anchor the full candidate tree before its own write.'
    Assert-Match $governanceScript 'function Assert-DuskFlowFenceSha256Manifest' 'Candidate validation must strictly verify recursive SHA256SUMS coverage.'
    Assert-Match $governanceScript 'candidateInventorySha256' 'Candidate validation must compare the manifest-anchored full-tree inventory digest.'
    Assert-Match $candidateScript 'inventorySha256 = \$leakToolDigest' 'Candidate must freeze the complete evidence-tool inventory digest.'
    Assert-Match $candidateScript 'Invoke-DuskFlowFenceAtomicDirectoryPromotion' 'Candidate output must appear only through atomic validated promotion.'
    Assert-Match $promotionScript 'Assert-DuskFlowFenceEvidenceSet' 'Formal promotion must validate the complete evidence matrix.'
    Assert-Match $promotionScript '(?s)\$sourceAfterEvidence = Assert-DuskFlowFenceFormalSource.*Invoke-DuskFlowFenceAtomicDirectoryPromotion' 'Formal promotion must recheck exact source provenance after evidence validation and before atomic output.'
    Assert-NotMatch $promotionScript '(?i)dotnet\s+(?:build|publish)|signtool\s+sign|SignToolPath\s+sign|iscc' 'Formal promotion must not rebuild or resign the tested candidate.'
    Assert-Match $governanceScript 'function Read-DuskFlowFenceJsonObject' 'Formal governance must use the strict JSON reader.'
    Assert-Match $governanceScript 'contains duplicate property' 'Formal governance must reject duplicate JSON properties.'
    Assert-Match $governanceScript 'function Get-DuskFlowFenceRequiredBoolean' 'Formal governance must enforce CLR JSON boolean types.'
    Assert-Match $governanceScript 'function Get-DuskFlowFencePayloadInventory' 'Formal governance must recursively inventory the complete payload.'
    Assert-Match $governanceScript 'Frozen candidate analyzer rejected' 'Formal governance must reanalyze each PCAP with the frozen candidate tool.'
    Assert-Match $governanceScript 'parsedPackets -le 0' 'Formal governance must reject empty or unparsable captures.'
    foreach ($scenario in @(
            'wired-campus-wifi-mobile-xray',
            'wifi-campus-usb-mobile-xray',
            'mobile-loss-blocked-xray',
            'mobile-loss-temporary-campus-override-xray',
            'mobile-restore-revokes-override-xray',
            'node-switch-subscription-xray',
            'wired-campus-wifi-mobile-sing-box',
            'app-explicit-exit-restores',
            'app-crash-restores',
            'service-restart-journal-first')) {
        Assert-Match $governanceScript ([regex]::Escape("'$scenario'")) "Formal evidence matrix is missing scenario $scenario."
    }
    Assert-Match $leakOptions '(?s)CampusComponentId is null.*MobileComponentId is null.*CampusComponentId == MobileComponentId' 'Physical evidence capture must require distinct campus and mobile NIC components.'
    Assert-Match $leakApplication 'report\.ParsedPacketCount > 0' 'Leak evidence must reject a zero-packet capture.'
    Assert-Match $leakApplication 'payloadInventorySha256' 'Leak evidence must record the complete candidate payload inventory digest.'
    Assert-Match $leakApplication 'inventorySha256 = evidenceToolInventorySha256' 'Leak evidence must bind itself to the frozen analyzer inventory.'
    Assert-Match $leakApplication 'startInfo\.ArgumentList\.Add\("verify-idle"\)' 'Exit/crash evidence must run the maintenance idle-baseline verifier.'
    Assert-Match $leakApplication 'if \(lifecycleCheck == "verify-idle"\)' 'Lifecycle evidence must include the verify-idle report in the frozen file set.'
    Assert-Match $leakApplication '(?s)private static async ValueTask<object> DescribeExecutableAsync\(.*?return new\s*\{\s*path = displayPath,\s*size = info\.Length,\s*sha256 = Convert\.ToHexString\(hash\),\s*\};\s*\}' 'Executable evidence must emit exactly the file fields accepted by formal governance.'
    Assert-Match $leakApplication 'sourceSet\.SetEquals\(current\)' 'NIC source evidence must cover every relevant current unicast address, including IPv6.'
    Assert-Match $leakApplication 'HardwareInterface.*Virtual' 'NIC role evidence must reject virtual/TUN adapters using Get-NetAdapter hardware identity.'
    Assert-Match $leakApplication 'VerifyInstalledPayloadInventoryAsync' 'Live evidence must bind the complete installed payload tree to the candidate inventory.'
    Assert-Match $leakApplication 'WindowsServiceStateDirectorySecurity\(\)\.Validate' 'Runtime evidence must validate protected ProgramData directory ACLs.'
    Assert-Match $leakApplication 'WindowsProgramDataFileSecurity\(\)\.Validate' 'Runtime evidence must validate protected journal/readiness file ACLs.'
    Assert-Match $leakOptions '"--doh-target"' 'Leak evidence must explicitly classify encrypted-DNS bootstrap targets.'
    Assert-Match $leakApplication 'service-evidence\.json' 'Leak capture must export the protected Service evidence ledger.'
    Assert-Match $governanceScript 'function Assert-DuskFlowFenceServiceEvidence' 'Formal governance must strictly validate Service-authored evidence.'
    Assert-Match $governanceScript 'AttemptedUnderBlockingPolicy' 'Blocked core probes must prove a managed request was issued under active blocking policy.'
    Assert-Match $governanceScript 'requestIssued' 'Formal governance must reject local-listener or node failures that never issued a managed request.'
    Assert-Match $governanceScript 'persistent cursor continuity across the SCM PID restart' 'Service restart evidence must retain a durable command cursor across PID lifetimes.'
    Assert-Match $governanceScript 'Node-switch evidence must name distinct old and new public proxy targets' 'Node-switch evidence must require distinct old/new mobile targets.'
    Assert-Match $governanceScript 'Independent physical scenarios cannot reuse the same ETL/PCAP capture tuple' 'Formal scenarios must not reuse a physical capture tuple.'

    Assert-Match $maintenanceCommand '"verify-idle" => MaintenanceCommandKind\.VerifyIdle' 'Maintenance CLI must expose verify-idle for lifecycle evidence.'
    Assert-Match $maintenanceOrchestrator 'CreateReport\("verify-idle"' 'Maintenance verify-idle must emit a structured report.'
    Assert-Match $serviceBootstrap 'Host\.CreateEmptyApplicationBuilder' 'Service recovery bootstrap must use an empty host builder.'
    Assert-Match $serviceBootstrap 'DisableDefaults = true' 'Service recovery bootstrap must disable default configuration providers.'
    Assert-Match $serviceProgram 'ServiceHostBootstrap\.CreateEmpty\(baseDirectory\)' 'Service Program must use the recovery-safe empty host bootstrap.'
    Assert-Match $serviceProgram 'IpcLeasePolicy\.ServiceLeaseTimeout' 'Service IPC lease timeout must use the shared policy.'
    Assert-Match $serviceProgram 'IpcLeasePolicy\.HeartbeatInterval' 'Service IPC heartbeat interval must use the shared policy.'
    Assert-Match $serviceClient 'IpcLeasePolicy\.Accepts\(hello\)' 'Client handshake must validate the service lease through the shared policy.'
    Assert-NotMatch $serviceProgram 'Host\.CreateApplicationBuilder|AddJsonFile|AddUserSecrets' 'Service recovery must not depend on default, JSON, or user-secret configuration.'
    Assert-NotMatch $serviceProject 'UserSecretsId|appsettings.*(?:Content|None)' 'Service project must not ship or bind appsettings/user-secret bootstrap inputs.'
    Assert-Match $childSupervisor ': this\(CreateConfiguredJob, new WindowsManagedChildProcessPlatform\(\), \[\]\)' 'Public child supervisor construction must pass a lazy Job factory without creating the Job.'
    Assert-Match $childSupervisor '(?s)StartAsync\(.*?var job = _job\.Value;' 'The Windows Job object must be created only at first child launch.'
    Assert-Match $childSupervisor '(?s)Dispose\(\).*?_job\.IsValueCreated.*?_job\.Value\.Dispose\(\)' 'Disposal must not create an otherwise-unused Windows Job object.'

    Assert-Match $updateVerifier 'WinVerifyTrust' 'Formal update packages must pass Windows Authenticode trust verification.'
    Assert-Match $updateVerifier 'ExportSubjectPublicKeyInfo' 'Formal update packages must compute the leaf signer SPKI identity.'
    Assert-Match $updateVerifier 'CryptographicOperations\.FixedTimeEquals' 'Formal update signer pin comparison must use fixed-time equality.'
    Assert-Match $updateConfiguration 'DuskFlowFence\.UpdateSignerSpkiSha256' 'Update configuration must read the embedded formal signer SPKI pin.'
    Assert-Match $localValidationScript "'/DLocalValidation=1'" 'Local validation build must compile the visibly marked installer flavor.'
    Assert-Match $localValidationScript 'DuskFlowFence-Setup-x64-local-validation\.exe' 'Local validation build must use a non-publishable asset name.'
    Assert-Match $localValidationScript '--self-contained' 'Local validation payload must be self-contained.'
    Assert-Match $localValidationScript 'win-x64' 'Local validation payload must target win-x64.'
    Assert-Match $localValidationScript 'DuskFlowFenceMaintenancePayloadBuild=true' 'Local validation must make the temporary Maintenance helper self-contained and single-file.'
    Assert-NotMatch $localValidationScript 'DuskFlowFenceReleaseBuild=true' 'Local validation must never enable formal release metadata or update settings.'
    Assert-Match $localValidationScript 'Assert-NoReparsePointBelowRepositoryRoot' 'Local validation cleanup must define the repository-root reparse guard.'
    Assert-Match $localValidationScript '(?s)Assert-NoReparsePointBelowRepositoryRoot -Path \$fullPath\s*Remove-Item -LiteralPath \$fullPath -Recurse -Force' 'Local validation must check the final target tree before recursive deletion.'
    Assert-Match $localValidationScript 'tests\\DuskFlowFence\.Tests\.Leak\\DuskFlowFence\.Tests\.Leak\.csproj' 'Local validation must publish the Leak CLI separately.'
    Assert-Match $localValidationScript 'leakToolRoot = Join-Path \$outputDirectory ''tools\\leak-testing''' 'Local validation Leak CLI must use the documented non-installed output path.'
    Assert-Match $localValidationScript 'installed = \$false' 'Local validation manifest must state that the Leak CLI is not installed.'
    Assert-Match $localValidationScript 'updateFeedEnabled\s*=\s*\$false' 'Local validation manifest must explicitly disable the update feed.'
    Assert-Match $localValidationScript 'publishable\s*=\s*\$false' 'Local validation manifest must explicitly reject publication.'
    Assert-NotMatch $localValidationScript 'DuskFlowFenceRepositoryOwner|DuskFlowFenceRepositoryName' 'Local validation builds must not inject GitHub update-feed metadata.'
    Assert-Match $buildProperties '<PackageLicenseExpression>AGPL-3\.0-only</PackageLicenseExpression>' 'Project license must remain AGPL-3.0-only.'
    foreach ($licenseDocument in @(
            $readmePath,
            $thirdPartyPath,
            $userGuidePath,
            (Join-Path $repositoryRoot 'docs\duskflowfence\product-requirements.md'),
            (Join-Path $repositoryRoot 'docs\duskflowfence\technical-architecture.md'),
            (Join-Path $repositoryRoot 'installer\README.md'))) {
        $licenseText = Get-Content -LiteralPath $licenseDocument -Raw
        Assert-NotMatch $licenseText 'AGPL-3\.0(?!-only)|\bAGPL\b(?!-3\.0-only)' "License wording must be AGPL-3.0-only in $licenseDocument."
    }
    foreach ($markdown in Get-ChildItem -LiteralPath $repositoryRoot -Recurse -File `
            -Filter '*.md' | Where-Object {
                $_.FullName -notmatch '[\\/](?:bin|obj|artifacts)[\\/]'
            }) {
        $markdownText = Get-Content -LiteralPath $markdown.FullName -Raw
        Assert-NotMatch $markdownText '(?m)--component(?:\s|<)' "Stale repeated --component syntax remains in $($markdown.FullName)."
        Assert-NotMatch $markdownText 'capture\.pcapng' "Stale single-PCAP evidence name remains in $($markdown.FullName)."
    }
    $acceptanceMatrix = Get-Content -LiteralPath (
        Join-Path $repositoryRoot 'docs\duskflowfence\acceptance-test-matrix.md') -Raw
    foreach ($requiredEvidenceOption in @(
            '--campus-component',
            '--mobile-component',
            '--doh-target',
            '--proxy-target',
            '--ipv6-target',
            '--direct-target',
            '--campus-dns-suffix',
            '--campus-beacon',
            '--expect-campus-proxy',
            '--expect-campus-doh',
            'capture-campus.pcapng',
            'capture-mobile.pcapng',
            'service-evidence.json')) {
        Assert-Match $acceptanceMatrix ([regex]::Escape($requiredEvidenceOption)) "Acceptance matrix is missing $requiredEvidenceOption."
    }

    $sensitivePattern = '(?i)(sk-[a-z0-9]{20,}|api[_-]?key\s*[:=]\s*["''][^"'']+|authorization\s*:\s*bearer\s+\S+)'
    foreach ($path in @(
            $installerPath,
            $releaseScriptPath,
            $candidateScriptPath,
            $promotionScriptPath,
            $governanceScriptPath,
            $localValidationScriptPath)) {
        $content = Get-Content -LiteralPath $path -Raw
        Assert-NotMatch $content $sensitivePattern "Potential embedded endpoint credential in $path."
    }

    try {
        [void](ConvertFrom-DuskFlowFenceStrictJsonObject `
            -Json '{"schemaVersion":2,"schemaVersion":2}' `
            -Context 'duplicate-key negative test')
        $failures.Add('Strict release JSON accepted duplicate property names.')
    }
    catch {
        # Expected: duplicate keys can otherwise let different parsers certify
        # different release identities from the same bytes.
    }

    try {
        $wrongBoolean = ConvertFrom-DuskFlowFenceStrictJsonObject `
            -Json '{"publishable":"false"}' `
            -Context 'wrong-type negative test'
        [void](Get-DuskFlowFenceRequiredBoolean `
            $wrongBoolean 'publishable' 'wrong-type negative test')
        $failures.Add('Strict release JSON accepted a string in place of a Boolean.')
    }
    catch {
        # Expected: governance never applies PowerShell truthiness to JSON.
    }

    $atomicTestRoot = Join-Path ([IO.Path]::GetTempPath()) (
        'DuskFlowFence-release-infrastructure-' + [Guid]::NewGuid().ToString('N'))
    try {
        $atomicPrepared = Join-Path $atomicTestRoot 'prepared'
        $atomicFinalParent = Join-Path $atomicTestRoot 'final'
        $atomicFinal = Join-Path $atomicFinalParent '1.2.3'
        New-Item -ItemType Directory -Path $atomicPrepared -Force | Out-Null
        New-Item -ItemType Directory -Path $atomicFinalParent -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $atomicPrepared 'sentinel.txt') `
            -Value 'not validated' -Encoding utf8NoBOM
        try {
            [void](Invoke-DuskFlowFenceAtomicDirectoryPromotion `
                -PreparedDirectory $atomicPrepared `
                -FinalDirectory $atomicFinal `
                -AllowedRoot $atomicTestRoot `
                -Validate { $false })
            $failures.Add('Atomic promotion accepted a validator that returned false.')
        }
        catch {
            # Expected: failed validation must leave the final path absent.
        }
        if (Test-Path -LiteralPath $atomicFinal) {
            $failures.Add('Atomic promotion created formal output after validation failed.')
        }

        $inventoryRoot = Join-Path $atomicTestRoot 'candidate-inventory-negative'
        New-Item -ItemType Directory -Path $inventoryRoot | Out-Null
        Set-Content -LiteralPath (Join-Path $inventoryRoot 'README.md') `
            -Value 'frozen documentation' -Encoding utf8NoBOM
        Set-Content -LiteralPath (Join-Path $inventoryRoot 'SECURITY.md') `
            -Value 'frozen security policy' -Encoding utf8NoBOM
        $frozenInventory = @(Get-DuskFlowFencePayloadInventory -PayloadRoot $inventoryRoot)
        $frozenInventoryDigest = Get-DuskFlowFencePayloadInventoryDigest `
            -Inventory $frozenInventory
        Write-DuskFlowFenceSha256Manifest -Directory $inventoryRoot
        Set-Content -LiteralPath (Join-Path $inventoryRoot 'README.md') `
            -Value 'tampered after candidate freeze' -Encoding utf8NoBOM
        Write-DuskFlowFenceSha256Manifest -Directory $inventoryRoot
        [void](Assert-DuskFlowFenceSha256Manifest -Directory $inventoryRoot)
        $tamperedInventory = @(Get-DuskFlowFencePayloadInventory `
            -PayloadRoot $inventoryRoot | Where-Object path -CNE 'SHA256SUMS.txt')
        $tamperedDigest = Get-DuskFlowFencePayloadInventoryDigest `
            -Inventory $tamperedInventory
        if ([string]::Equals(
                $frozenInventoryDigest,
                $tamperedDigest,
                [StringComparison]::OrdinalIgnoreCase)) {
            $failures.Add('Frozen candidate inventory did not detect document tampering after SHA256SUMS recomputation.')
        }
    }
    finally {
        $resolvedTempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        $resolvedAtomicRoot = [IO.Path]::GetFullPath($atomicTestRoot)
        if ($resolvedAtomicRoot.StartsWith(
                $resolvedTempRoot + '\DuskFlowFence-release-infrastructure-',
                [StringComparison]::OrdinalIgnoreCase) -and
            (Test-Path -LiteralPath $resolvedAtomicRoot)) {
            Remove-Item -LiteralPath $resolvedAtomicRoot -Recurse -Force
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($PayloadRoot)) {
    $payloadFullPath = [IO.Path]::GetFullPath($PayloadRoot)
    try {
        $payloadRuntimeAudit = Get-DuskFlowFenceRuntimePackAudit `
            -Root $payloadFullPath `
            -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion `
            -RequireWindowsDesktop
        if ($payloadRuntimeAudit.DepsFileCount -le 0) {
            $failures.Add('Payload runtime audit did not inspect any deps.json files.')
        }
    }
    catch {
        $failures.Add("Payload runtime-pack audit failed: $($_.Exception.Message)")
    }

    $payloadRuntimeNoticePath = Join-Path $payloadFullPath (
        $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $payloadRuntimeNoticePath -PathType Leaf)) {
        $failures.Add("Payload is missing the original .NET runtime notice: $payloadRuntimeNoticePath")
    }
    else {
        try {
            $sourceNotice = Get-DuskFlowFenceRuntimeNoticeSource `
                -RepositoryRoot $repositoryRoot `
                -RuntimeVersion $DuskFlowFenceApprovedRuntimePackVersion
            $payloadNoticeHash = (Get-FileHash -LiteralPath $payloadRuntimeNoticePath -Algorithm SHA256).Hash
            if ($payloadNoticeHash -ne $sourceNotice.Sha256) {
                $failures.Add('Payload .NET runtime notice is not the unmodified file from the approved runtime pack.')
            }
        }
        catch {
            $failures.Add("Could not verify the payload .NET runtime notice source: $($_.Exception.Message)")
        }
    }
    $executables = @{
        App = 'DuskFlowFence.App.exe'
        Service = 'DuskFlowFence.Service.exe'
        CoreShim = 'DuskFlowFence.CoreShim.exe'
        DnsBroker = 'DuskFlowFence.DnsBroker.exe'
        DirectRelay = 'DuskFlowFence.DirectRelay.exe'
        Maintenance = 'DuskFlowFence.Maintenance.exe'
    }

    foreach ($entry in $executables.GetEnumerator()) {
        $path = Join-Path (Join-Path $payloadFullPath $entry.Key) $entry.Value
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $failures.Add("Published executable is missing: $path")
            continue
        }

        if ((Get-PeMachine -Path $path) -ne 0x8664) {
            $failures.Add("Published executable is not AMD64: $path")
        }
    }

    # Treat the payload root as the post-install {app} tree. The Service binary
    # must have every process it launches in a sibling component directory.
    $simulatedServicePath = Join-Path (Join-Path $payloadFullPath 'Service') 'DuskFlowFence.Service.exe'
    $simulatedInstallRoot = [IO.Directory]::GetParent(
        [IO.Path]::GetDirectoryName($simulatedServicePath)).FullName
    foreach ($sibling in @{
            App = 'DuskFlowFence.App.exe'
            CoreShim = 'DuskFlowFence.CoreShim.exe'
            DnsBroker = 'DuskFlowFence.DnsBroker.exe'
            DirectRelay = 'DuskFlowFence.DirectRelay.exe'
        }.GetEnumerator()) {
        $siblingPath = Join-Path (Join-Path $simulatedInstallRoot $sibling.Key) $sibling.Value
        if (-not (Test-Path -LiteralPath $siblingPath -PathType Leaf)) {
            $failures.Add("Simulated install tree is missing the Service sibling: $siblingPath")
        }
    }

    foreach ($executable in Get-ChildItem -LiteralPath $payloadFullPath -Recurse -File -Filter '*.exe') {
        if ((Get-PeMachine -Path $executable.FullName) -ne 0x8664) {
            $failures.Add("Published executable is not AMD64: $($executable.FullName)")
        }
    }

    foreach ($library in Get-ChildItem -LiteralPath $payloadFullPath -Recurse -File -Filter '*.dll') {
        if ((Get-PeMachine -Path $library.FullName) -eq 0xAA64) {
            $failures.Add("Published library contains an ARM64 binary: $($library.FullName)")
        }
    }

    $forbiddenPayload = Get-ChildItem -LiteralPath $payloadFullPath -Recurse -Force |
        Where-Object { $_.FullName -match '(?i)(arm64|portable)' }
    if ($null -ne $forbiddenPayload) {
        $failures.Add('Payload contains an ARM64 or portable artifact.')
    }
}

if (-not [string]::IsNullOrWhiteSpace($CandidateDirectory)) {
    $candidateFullPath = [IO.Path]::GetFullPath($CandidateDirectory)
    $candidateManifestPath = Join-Path $candidateFullPath 'candidate-manifest.json'
    if (-not (Test-Path -LiteralPath $candidateManifestPath -PathType Leaf)) {
        $failures.Add("Release candidate manifest is missing: $candidateManifestPath")
    }
    else {
        try {
            $candidateDocument = Read-DuskFlowFenceJsonObject `
                -Path $candidateManifestPath -Context 'infrastructure candidate manifest'
            $candidateSource = Get-DuskFlowFenceRequiredObject `
                $candidateDocument 'source' 'infrastructure candidate manifest'
            $sourceIdentity = [pscustomobject]@{
                SourceCommit = Get-DuskFlowFenceRequiredString `
                    $candidateDocument 'sourceCommit' 'infrastructure candidate manifest'
                TagName = Get-DuskFlowFenceRequiredString `
                    $candidateSource 'tag' 'infrastructure candidate source'
                TagObject = Get-DuskFlowFenceRequiredString `
                    $candidateSource 'tagObject' 'infrastructure candidate source'
                OriginUrl = Get-DuskFlowFenceRequiredString `
                    $candidateSource 'originUrl' 'infrastructure candidate source'
                RemoteTagObject = Get-DuskFlowFenceRequiredString `
                    $candidateSource 'remoteTagObject' 'infrastructure candidate source'
                RemoteTagCommit = Get-DuskFlowFenceRequiredString `
                    $candidateSource 'remoteTagCommit' 'infrastructure candidate source'
            }
            $candidateSigning = Get-DuskFlowFenceRequiredObject `
                $candidateDocument 'signing' 'infrastructure candidate manifest'
            [void](Assert-DuskFlowFenceCandidateManifest `
                -CandidateDirectory $candidateFullPath `
                -Version (Get-DuskFlowFenceRequiredString `
                    $candidateDocument 'version' 'infrastructure candidate manifest') `
                -RepositoryOwner (Get-DuskFlowFenceRequiredString `
                    $candidateDocument 'repositoryOwner' 'infrastructure candidate manifest') `
                -RepositoryName (Get-DuskFlowFenceRequiredString `
                    $candidateDocument 'repositoryName' 'infrastructure candidate manifest') `
                -Source $sourceIdentity `
                -ExpectedSignerThumbprint (Get-DuskFlowFenceRequiredString `
                    $candidateSigning 'certificateThumbprint' 'infrastructure candidate signing'))
            foreach ($requiredName in @(
                    'DO-NOT-PUBLISH.txt',
                    'SIGNING-STATUS.txt',
                    'candidate-manifest.json',
                    'SHA256SUMS.txt')) {
                if (-not (Test-Path -LiteralPath `
                        (Join-Path $candidateFullPath $requiredName) -PathType Leaf)) {
                    $failures.Add("Release candidate metadata is missing: $requiredName")
                }
            }
            Test-Sha256Manifest -Directory $candidateFullPath
        }
        catch {
            $failures.Add("Release candidate validation failed: $($_.Exception.Message)")
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($ReleaseDirectory)) {
    $releaseFullPath = [IO.Path]::GetFullPath($ReleaseDirectory)
    $expectedAsset = Join-Path $releaseFullPath $assetName
    if (-not (Test-Path -LiteralPath $expectedAsset -PathType Leaf)) {
        $failures.Add("Release asset is missing: $expectedAsset")
    }

    foreach ($requiredName in @(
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
        if (-not (Test-Path -LiteralPath (Join-Path $releaseFullPath $requiredName) -PathType Leaf)) {
            $failures.Add("Release metadata is missing: $requiredName")
        }
    }

    foreach ($relativePath in @($DuskFlowFenceRuntimeNoticeRelativePath) +
        @($DuskFlowFenceReleaseDocumentRelativePaths)) {
        $requiredPath = Join-Path $releaseFullPath $relativePath.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
            $failures.Add("Release nested document is missing: $relativePath")
        }
    }

    Test-MarkdownRelativeLinks `
        -MarkdownPath (Join-Path $releaseFullPath 'README.md') `
        -AllowedRoot $releaseFullPath

    $releaseManifestPath = Join-Path $releaseFullPath 'release-manifest.json'
    if (Test-Path -LiteralPath $releaseManifestPath -PathType Leaf) {
        try {
            $releaseManifest = Read-DuskFlowFenceJsonObject `
                -Path $releaseManifestPath -Context 'formal release manifest'
            $releaseRuntimePacks = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'runtimePacks' 'formal release manifest'
            $releaseSigning = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'signing' 'formal release manifest'
            $releaseInstaller = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'installer' 'formal release manifest'
            $releaseCandidate = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'candidate' 'formal release manifest'
            $releaseSourceArchive = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'sourceArchive' 'formal release manifest'
            $releaseSource = Get-DuskFlowFenceRequiredObject `
                $releaseManifest 'source' 'formal release manifest'
            if ((Get-DuskFlowFenceRequiredInteger `
                        $releaseManifest 'schemaVersion' 'formal release manifest') -ne 2 -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseManifest 'buildKind' 'formal release manifest') -cne 'release' -or
                -not (Get-DuskFlowFenceRequiredBoolean `
                    $releaseManifest 'publishable' 'formal release manifest') -or
                -not (Get-DuskFlowFenceRequiredBoolean `
                    $releaseManifest 'updateFeedEnabled' 'formal release manifest') -or
                (Get-DuskFlowFenceRequiredBoolean `
                        $releaseManifest 'arm64' 'formal release manifest') -or
                (Get-DuskFlowFenceRequiredBoolean `
                        $releaseManifest 'portable' 'formal release manifest') -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseManifest 'license' 'formal release manifest') -cne 'AGPL-3.0-only' -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseManifest 'sdkVersion' 'formal release manifest') -cne
                    $DuskFlowFenceRequiredSdkVersion -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseRuntimePacks 'Microsoft.NETCore.App' 'formal runtime packs') -cne
                    $DuskFlowFenceApprovedRuntimePackVersion -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseRuntimePacks 'Microsoft.WindowsDesktop.App' 'formal runtime packs') -cne
                    $DuskFlowFenceApprovedRuntimePackVersion -or
                (Get-DuskFlowFenceRequiredInteger `
                        $releaseManifest 'auditedDepsFiles' 'formal release manifest') -le 0 -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseManifest 'dotNetRuntimeThirdPartyNotice' 'formal release manifest') -cne
                    $DuskFlowFenceRuntimeNoticeRelativePath -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseSigning 'status' 'formal signing') -cne 'signed-and-verified' -or
                -not (Get-DuskFlowFenceRequiredBoolean `
                    $releaseSigning 'signedUninstaller' 'formal signing') -or
                (Get-DuskFlowFenceRequiredBoolean `
                        $releaseSource 'dirty' 'formal source')) {
                $failures.Add('Release manifest is not an exact signed, clean-source, schema-v2 publishable release.')
            }

            $requiredScenarios = @(Get-DuskFlowFenceRequiredStringArray `
                $releaseManifest 'requiredScenarios' 'formal release manifest')
            $evidence = @(Get-DuskFlowFenceRequiredArray `
                $releaseManifest 'evidence' 'formal release manifest')
            $scenarioSet = [Collections.Generic.HashSet[string]]::new(
                [StringComparer]::Ordinal)
            foreach ($scenario in $requiredScenarios) {
                [void]$scenarioSet.Add($scenario)
            }
            if ($requiredScenarios.Count -ne $DuskFlowFenceRequiredReleaseScenarios.Count -or
                $evidence.Count -ne $DuskFlowFenceRequiredReleaseScenarios.Count -or
                @($DuskFlowFenceRequiredReleaseScenarios.Keys | Where-Object {
                        -not $scenarioSet.Contains($_)
                    }).Count -ne 0) {
                $failures.Add('Formal release manifest does not contain the exact complete physical scenario matrix.')
            }

            $releaseNoticePath = Join-Path $releaseFullPath (
                $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\'))
            if (Test-Path -LiteralPath $releaseNoticePath -PathType Leaf) {
                $releaseNoticeHash = (Get-FileHash -LiteralPath $releaseNoticePath -Algorithm SHA256).Hash
                if ((Get-DuskFlowFenceRequiredString `
                            $releaseManifest 'dotNetRuntimeThirdPartyNoticeSha256' `
                            'formal release manifest') -cne $releaseNoticeHash) {
                    $failures.Add('Release manifest runtime notice SHA-256 does not match the distributed original file.')
                }
            }

            if ((Get-DuskFlowFenceRequiredString `
                        $releaseInstaller 'path' 'formal installer') -cne $assetName -or
                (Get-DuskFlowFenceRequiredInteger `
                        $releaseInstaller 'size' 'formal installer') -ne
                    (Get-Item -LiteralPath $expectedAsset).Length -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseInstaller 'sha256' 'formal installer') -cne
                    (Get-FileHash -LiteralPath $expectedAsset -Algorithm SHA256).Hash) {
                $failures.Add('Formal installer does not match its exact manifest record.')
            }
            $expectedThumbprint = Get-DuskFlowFenceRequiredString `
                $releaseSigning 'certificateThumbprint' 'formal signing'
            $expectedSpki = Get-DuskFlowFenceRequiredString `
                $releaseSigning 'signerSpkiSha256' 'formal signing'
            $formalSignature = Assert-DuskFlowFenceAuthenticodeSignature `
                -Path $expectedAsset `
                -ExpectedThumbprint $expectedThumbprint `
                -RequireTimestamp
            if ((Get-DuskFlowFenceCertificateSpkiSha256 `
                        -Certificate $formalSignature.SignerCertificate) -cne
                    $expectedSpki.ToUpperInvariant()) {
                $failures.Add('Formal installer signer SPKI does not match its pinned release identity.')
            }

            $candidateManifestCopy = Join-Path $releaseFullPath 'candidate-manifest.json'
            if ((Get-DuskFlowFenceRequiredString `
                        $releaseCandidate 'manifest' 'formal candidate') -cne
                    'candidate-manifest.json' -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseCandidate 'manifestSha256' 'formal candidate') -cne
                    (Get-FileHash -LiteralPath $candidateManifestCopy -Algorithm SHA256).Hash) {
                $failures.Add('Formal release does not contain the exact tested candidate manifest.')
            }

            $sourceArchiveName = Get-DuskFlowFenceRequiredString `
                $releaseSourceArchive 'path' 'formal source archive'
            if ($sourceArchiveName -notmatch '^DuskFlowFence-(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)-source\.zip$' -or
                $sourceArchiveName.Contains('/') -or $sourceArchiveName.Contains('\')) {
                throw 'Formal source archive name is unsafe or noncanonical.'
            }
            $sourceArchivePath = Join-Path $releaseFullPath $sourceArchiveName
            if (-not (Test-Path -LiteralPath $sourceArchivePath -PathType Leaf) -or
                (Get-DuskFlowFenceRequiredInteger `
                        $releaseSourceArchive 'size' 'formal source archive') -ne
                    (Get-Item -LiteralPath $sourceArchivePath).Length -or
                (Get-DuskFlowFenceRequiredString `
                        $releaseSourceArchive 'sha256' 'formal source archive') -cne
                    (Get-FileHash -LiteralPath $sourceArchivePath -Algorithm SHA256).Hash) {
                $failures.Add('Formal release corresponding-source archive is missing or changed.')
            }
        }
        catch {
            $failures.Add("Release manifest is invalid JSON or incomplete: $($_.Exception.Message)")
        }
    }

    $unexpected = Get-ChildItem -LiteralPath $releaseFullPath -File |
        Where-Object {
            $_.Name -match '(?i)(arm64|portable)' -or
            ($_.Extension -eq '.exe' -and $_.Name -ne $assetName)
        }
    if ($null -ne $unexpected) {
        $failures.Add('Release directory contains an unexpected executable, ARM64, or portable asset.')
    }

    Test-Sha256Manifest -Directory $releaseFullPath
}

if (-not [string]::IsNullOrWhiteSpace($LocalValidationDirectory)) {
    $localFullPath = [IO.Path]::GetFullPath($LocalValidationDirectory)
    $localAssetName = 'DuskFlowFence-Setup-x64-local-validation.exe'
    $localAsset = Join-Path $localFullPath $localAssetName
    if (-not (Test-Path -LiteralPath $localAsset -PathType Leaf)) {
        $failures.Add("Local validation installer is missing: $localAsset")
    }
    else {
        $signature = Get-AuthenticodeSignature -LiteralPath $localAsset
        if ($signature.Status -ne [Management.Automation.SignatureStatus]::NotSigned) {
            $failures.Add('Local validation installer must be explicitly unsigned.')
        }
        if ((Get-Item -LiteralPath $localAsset).VersionInfo.FileDescription -notmatch
            '(?i)local validation.*update feed disabled') {
            $failures.Add('Local validation installer metadata is not visibly marked or does not disable updates.')
        }
    }

    foreach ($requiredName in @(
            'LICENSE',
            'README.md',
            'SECURITY.md',
            'THIRD-PARTY-NOTICES.md',
            'THIRD-PARTY-LICENSE-DOTNET-MIT.txt',
            'THIRD-PARTY-LICENSE-INNO-SETUP.txt',
            'LOCAL-VALIDATION.txt',
            'SIGNING-STATUS.txt',
            'local-validation-manifest.json',
            'SHA256SUMS.txt')) {
        if (-not (Test-Path -LiteralPath (Join-Path $localFullPath $requiredName) -PathType Leaf)) {
            $failures.Add("Local validation metadata is missing: $requiredName")
        }
    }

    foreach ($relativePath in @($DuskFlowFenceRuntimeNoticeRelativePath) +
        @($DuskFlowFenceReleaseDocumentRelativePaths)) {
        $requiredPath = Join-Path $localFullPath $relativePath.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
            $failures.Add("Local validation nested document is missing: $relativePath")
        }
    }

    Test-MarkdownRelativeLinks `
        -MarkdownPath (Join-Path $localFullPath 'README.md') `
        -AllowedRoot $localFullPath

    $leakToolRelativePath = 'tools/leak-testing/DuskFlowFence.Tests.Leak.exe'
    $leakToolPath = Join-Path $localFullPath $leakToolRelativePath.Replace('/', '\')
    if (-not (Test-Path -LiteralPath $leakToolPath -PathType Leaf)) {
        $failures.Add("Local validation Leak CLI is missing: $leakToolPath")
    }
    else {
        if ((Get-PeMachine -Path $leakToolPath) -ne 0x8664) {
            $failures.Add('Local validation Leak CLI is not AMD64.')
        }
        try {
            $leakRuntimeAudit = Get-DuskFlowFenceRuntimePackAudit `
                -Root ([IO.Path]::GetDirectoryName($leakToolPath)) `
                -ApprovedVersion $DuskFlowFenceApprovedRuntimePackVersion
            if ($leakRuntimeAudit.DepsFileCount -le 0) {
                $failures.Add('Local validation Leak CLI runtime audit did not inspect a deps.json file.')
            }
        }
        catch {
            $failures.Add("Local validation Leak CLI runtime-pack audit failed: $($_.Exception.Message)")
        }
    }

    $localManifestPath = Join-Path $localFullPath 'local-validation-manifest.json'
    if (Test-Path -LiteralPath $localManifestPath -PathType Leaf) {
        try {
            $localManifest = Get-Content -LiteralPath $localManifestPath -Raw |
                ConvertFrom-Json
            if ($localManifest.buildKind -ne 'local-validation' -or
                $localManifest.publishable -ne $false -or
                $localManifest.updateFeedEnabled -ne $false -or
                $localManifest.runtimeIdentifier -ne 'win-x64' -or
                $localManifest.selfContained -ne $true -or
                $localManifest.portable -ne $false -or
                $localManifest.arm64 -ne $false -or
                $localManifest.windowsX64AssetName -ne $localAssetName -or
                $localManifest.signingStatus -ne 'unsigned-local-validation' -or
                $localManifest.license -ne 'AGPL-3.0-only' -or
                $localManifest.sdkVersion -ne $DuskFlowFenceRequiredSdkVersion -or
                $localManifest.runtimePacks.'Microsoft.NETCore.App' -ne
                    $DuskFlowFenceApprovedRuntimePackVersion -or
                $localManifest.runtimePacks.'Microsoft.WindowsDesktop.App' -ne
                    $DuskFlowFenceApprovedRuntimePackVersion -or
                $localManifest.auditedDepsFiles -le 0 -or
                $localManifest.dotNetRuntimeThirdPartyNotice -ne
                    $DuskFlowFenceRuntimeNoticeRelativePath -or
                $localManifest.leakTestingTool.path -ne $leakToolRelativePath -or
                $localManifest.leakTestingTool.selfContained -ne $true -or
                $localManifest.leakTestingTool.installed -ne $false -or
                $localManifest.leakTestingTool.runtimePackVersion -ne
                    $DuskFlowFenceApprovedRuntimePackVersion -or
                $localManifest.leakTestingTool.buildManifest -ne
                    'local-validation-manifest.json' -or
                $localManifest.leakTestingTool.payloadRoot -ne '../payload') {
                $failures.Add('Local validation manifest does not fail closed against publication, updates, signing, ARM64, or portable output.')
            }
            $localNoticePath = Join-Path $localFullPath (
                $DuskFlowFenceRuntimeNoticeRelativePath.Replace('/', '\'))
            if (Test-Path -LiteralPath $localNoticePath -PathType Leaf) {
                $localNoticeHash = (Get-FileHash -LiteralPath $localNoticePath -Algorithm SHA256).Hash
                if ($localManifest.dotNetRuntimeThirdPartyNoticeSha256 -ne $localNoticeHash) {
                    $failures.Add('Local validation manifest runtime notice SHA-256 does not match the distributed original file.')
                }
            }
        }
        catch {
            $failures.Add("Local validation manifest is invalid JSON: $($_.Exception.Message)")
        }
    }

    $unexpectedLocal = Get-ChildItem -LiteralPath $localFullPath -File |
        Where-Object {
            $_.Name -match '(?i)(arm64|portable)' -or
            ($_.Extension -eq '.exe' -and $_.Name -ne $localAssetName) -or
            $_.Name -eq $assetName
        }
    if ($null -ne $unexpectedLocal) {
        $failures.Add('Local validation output contains a publishable, unexpected, ARM64, or portable asset.')
    }

    Test-Sha256Manifest -Directory $localFullPath
}

if ($failures.Count -gt 0) {
    throw "Release infrastructure validation failed:`n - $($failures -join "`n - ")"
}

Write-Host 'Release infrastructure validation passed.'
