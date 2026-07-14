#ifndef AppVersion
  #error AppVersion must be supplied by the release script.
#endif
#ifndef PayloadRoot
  #error PayloadRoot must be supplied by the release script.
#endif
#ifndef RepositoryRoot
  #error RepositoryRoot must be supplied by the release script.
#endif
#ifndef InstallerOutput
  #error InstallerOutput must be supplied by the release script.
#endif
#ifdef SignedRelease
  #ifndef SignedUninstallerDir
    #error SignedUninstallerDir must be supplied for a signed release candidate.
  #endif
#endif

#define ProductName "DuskFlowFence"
#define ProductPublisher "DuskFlowFence contributors"
#define ServiceBinary "DuskFlowFence.Service.exe"
#define MaintenanceBinary "DuskFlowFence.Maintenance.exe"

#ifdef LocalValidation
  #define DisplayProductName "DuskFlowFence (local validation)"
  #define DisplayVersionSuffix " (update feed disabled)"
  #define InstallerDescription "DuskFlowFence LOCAL VALIDATION - UPDATE FEED DISABLED"
#else
  #define DisplayProductName ProductName
  #define DisplayVersionSuffix ""
  #define InstallerDescription "DuskFlowFence Windows x64 installer"
#endif

[Setup]
AppId={{DC737F43-C93D-4CE5-9D74-4E7E61302C29}
AppName={#DisplayProductName}
AppVersion={#AppVersion}
AppVerName={#DisplayProductName} {#AppVersion}{#DisplayVersionSuffix}
AppPublisher={#ProductPublisher}
AppCopyright=Copyright (C) DuskFlowFence contributors
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#ProductPublisher}
VersionInfoDescription={#InstallerDescription}
VersionInfoProductName={#ProductName}
DefaultDirName={autopf64}\DuskFlowFence
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName=DuskFlowFence
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.22000
OutputDir={#InstallerOutput}
#ifdef LocalValidation
OutputBaseFilename=DuskFlowFence-Setup-x64-local-validation
InfoBeforeFile={#RepositoryRoot}\installer\LOCAL-VALIDATION-NOTICE.txt
#else
OutputBaseFilename=DuskFlowFence-Setup-x64
#endif
LicenseFile={#RepositoryRoot}\LICENSE
InfoAfterFile={#RepositoryRoot}\installer\INSTALL-NOTES.txt
AppReadmeFile={app}\README.md
AppMutex=Global\DuskFlowFence.AppRunning
UninstallDisplayIcon={app}\App\DuskFlowFence.App.exe
UninstallDisplayName=DuskFlowFence
Uninstallable=yes
CloseApplications=yes
RestartApplications=no
AllowCancelDuringInstall=no
ChangesAssociations=no
ChangesEnvironment=no
Compression=lzma2/max
SolidCompression=yes
SetupLogging=yes
WizardStyle=modern
#ifdef SignedRelease
SignTool=DuskFlowFenceAuthenticode
SignedUninstaller=yes
SignedUninstallerDir={#SignedUninstallerDir}
#else
SignedUninstaller=no
#endif

[Dirs]
Name: "{app}"; Permissions: system-full admins-full
Name: "{app}\App"; Permissions: system-full admins-full
Name: "{app}\Service"; Permissions: system-full admins-full
Name: "{app}\CoreShim"; Permissions: system-full admins-full
Name: "{app}\DnsBroker"; Permissions: system-full admins-full
Name: "{app}\DirectRelay"; Permissions: system-full admins-full
Name: "{app}\Maintenance"; Permissions: system-full admins-full

[Files]
Source: "{#PayloadRoot}\App\*"; DestDir: "{app}\App"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\Service\*"; DestDir: "{app}\Service"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\CoreShim\*"; DestDir: "{app}\CoreShim"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\DnsBroker\*"; DestDir: "{app}\DnsBroker"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\DirectRelay\*"; DestDir: "{app}\DirectRelay"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\Maintenance\*"; DestDir: "{app}\Maintenance"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RepositoryRoot}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepositoryRoot}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepositoryRoot}\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepositoryRoot}\THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepositoryRoot}\THIRD-PARTY-LICENSE-DOTNET-MIT.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepositoryRoot}\THIRD-PARTY-LICENSE-INNO-SETUP.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadRoot}\third-party\dotnet-runtime\THIRD-PARTY-NOTICES.TXT"; DestDir: "{app}\third-party\dotnet-runtime"; Flags: ignoreversion
Source: "{#RepositoryRoot}\docs\duskflowfence\*.md"; DestDir: "{app}\docs\duskflowfence"; Flags: ignoreversion
Source: "{#PayloadRoot}\Maintenance\{#MaintenanceBinary}"; DestName: "DuskFlowFence.Maintenance.SetupHelper.exe"; Flags: dontcopy
Source: "{#RepositoryRoot}\installer\service-ready.marker"; DestDir: "{tmp}"; Flags: deleteafterinstall; AfterInstall: ConfigureAndStartService

[Icons]
Name: "{group}\DuskFlowFence"; Filename: "{app}\App\DuskFlowFence.App.exe"; WorkingDir: "{app}\App"

[Code]
const
  MaintenanceTimeoutArguments = '--timeout-seconds 90';

var
  HadExistingService: Boolean;
  ServiceSnapshotCaptured: Boolean;
  ExistingServiceRollbackRequired: Boolean;
  PreparedForInstall: Boolean;
  ServiceConfigurationAttempted: Boolean;
  InstallCompleted: Boolean;

function TempMaintenancePath: String;
begin
  Result := ExpandConstant('{tmp}\DuskFlowFence.Maintenance.SetupHelper.exe');
end;

function InstalledMaintenancePath: String;
begin
  Result := ExpandConstant('{app}\Maintenance\{#MaintenanceBinary}');
end;

function InstalledServiceBinaryPath: String;
begin
  Result := ExpandConstant('{app}\Service\{#ServiceBinary}');
end;

function ServiceSnapshotPath: String;
begin
  Result := ExpandConstant('{tmp}\DuskFlowFence.service-config.rollback.json');
end;

function RollbackFailureLogPath: String;
begin
  Result := ExpandConstant(
    '{commonappdata}\DuskFlowFence\Logs\installer-rollback-failure.log');
end;

procedure ReportRollbackFailure(const Operation: String; ResultCode: Integer);
var
  FailureLog: String;
  LogLine: String;
  FailureMessage: String;
begin
  FailureLog := RollbackFailureLogPath;
  LogLine := GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') +
    ' | ' + Operation + ' | maintenance exit code ' +
    IntToStr(ResultCode) + #13#10;
  Log('CRITICAL: ' + Operation + ' failed with maintenance exit code ' +
    IntToStr(ResultCode) + '. SCM rollback is not verified.');
  if ForceDirectories(ExtractFileDir(FailureLog)) then
  begin
    if not SaveStringToFile(FailureLog, LogLine, True) then
      Log('CRITICAL: Could not persist the installer rollback failure log.');
  end
  else
    Log('CRITICAL: Could not create the installer rollback failure log directory.');

  FailureMessage := Format(
    'DuskFlowFence 安装失败，且原有服务配置未能完成回滚验证（错误 %d）。', [ResultCode]);
  FailureMessage := FailureMessage + #13#10 +
    '安装器不会声称回滚成功。请保留安装日志，并检查：' + #13#10 +
    FailureLog;
  SuppressibleMsgBox(
    FailureMessage, mbCriticalError, MB_OK, IDOK);
end;

function RunMaintenance(const ExecutablePath, Arguments: String;
  var ResultCode: Integer): Boolean;
begin
  Log('Running the DuskFlowFence maintenance helper.');
  Result := Exec(ExecutablePath, Arguments, '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode);
  if not Result then
    Log(Format('Maintenance helper launch failed with Win32 error %d.', [ResultCode]))
  else if ResultCode <> 0 then
    Log(Format('Maintenance helper returned %d.', [ResultCode]));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  PreparedForInstall := False;
  ServiceConfigurationAttempted := False;
  ExtractTemporaryFile('DuskFlowFence.Maintenance.SetupHelper.exe');

  if not RunMaintenance(TempMaintenancePath,
      'service-exists ' + MaintenanceTimeoutArguments, ResultCode) then
  begin
    Result := '无法检查 DuskFlowFence 服务状态，安装未开始。';
    Exit;
  end;

  if ResultCode = 0 then
    HadExistingService := True
  else if ResultCode = 3 then
    HadExistingService := False
  else
  begin
    Result := Format('无法检查 DuskFlowFence 服务状态（错误 %d），安装未开始。', [ResultCode]);
    Exit;
  end;

  if HadExistingService then
  begin
    if not ServiceSnapshotCaptured then
    begin
      if (not RunMaintenance(TempMaintenancePath,
          'service-snapshot --snapshot-file "' + ServiceSnapshotPath + '"',
          ResultCode)) or (ResultCode <> 0) then
      begin
        Result := Format(
          '无法安全记录原有 DuskFlowFence 服务配置（错误 %d）。安装或升级已阻止。', [ResultCode]);
        Exit;
      end;
      ServiceSnapshotCaptured := True;
    end
    else if not FileExists(ServiceSnapshotPath) then
    begin
      Result := '原有 DuskFlowFence 服务配置快照丢失。安装或升级已阻止。';
      Exit;
    end;

    { service-stop can stop or otherwise mutate the existing service before a
      later restore/clean verification reports failure. From this point on,
      setup teardown must use the durable snapshot even when PrepareToInstall
      itself returns an error. }
    ExistingServiceRollbackRequired := True;
    if (not RunMaintenance(TempMaintenancePath,
        'service-stop --snapshot-file "' + ServiceSnapshotPath + '" ' +
        MaintenanceTimeoutArguments, ResultCode)) or
        (ResultCode <> 0) then
    begin
      Result := Format(
        'DuskFlowFence 服务未能安全停止并完成网络恢复（错误 %d）。安装或升级已阻止。', [ResultCode]);
      Exit;
    end;
  end;

  { Rollback is eligible only after the service state was positively identified
    and an existing service was stopped successfully. A query or stop failure
    must never be interpreted as permission to delete an allegedly new service. }
  PreparedForInstall := True;
end;

procedure ConfigureAndStartService;
var
  Arguments: String;
  ResultCode: Integer;
begin
  Arguments := 'service-install --service-binary "' +
    InstalledServiceBinaryPath + '" ' +
    MaintenanceTimeoutArguments;
  ServiceConfigurationAttempted := True;
  if (not RunMaintenance(InstalledMaintenancePath, Arguments, ResultCode)) or
      (ResultCode <> 0) then
    RaiseException(Format(
      'DuskFlowFence 服务安装或启动失败（错误 %d），安装不能继续。', [ResultCode]));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssDone then
  begin
    InstallCompleted := True;
    if FileExists(ServiceSnapshotPath) and
        (not DeleteFile(ServiceSnapshotPath)) then
      Log('The completed install could not remove its temporary SCM snapshot.');
  end;
end;

procedure DeinitializeSetup;
var
  HelperPath: String;
  ResultCode: Integer;
begin
  if InstallCompleted then
    Exit;

  if HadExistingService then
  begin
    if not ExistingServiceRollbackRequired then
      Exit;
  end
  else if (not PreparedForInstall) or (not ServiceConfigurationAttempted) then
    Exit;

  { Prefer the immutable single-file helper extracted before payload mutation.
    The installed copy may be incomplete when file installation itself failed. }
  if FileExists(TempMaintenancePath) then
    HelperPath := TempMaintenancePath
  else
    HelperPath := InstalledMaintenancePath;

  if not FileExists(HelperPath) then
  begin
    ReportRollbackFailure('Maintenance rollback helper is unavailable', -1);
    Exit;
  end;

  if HadExistingService then
  begin
    if not FileExists(ServiceSnapshotPath) then
    begin
      ReportRollbackFailure('Existing-service SCM snapshot is unavailable', -2);
      Exit;
    end;

    if (not RunMaintenance(HelperPath,
        'service-restore-config --snapshot-file "' + ServiceSnapshotPath +
        '" ' + MaintenanceTimeoutArguments, ResultCode)) or
        (ResultCode <> 0) then
    begin
      ReportRollbackFailure(
        'Existing-service SCM configuration restore or verification', ResultCode);
      Exit;
    end;

    Log('Existing-service SCM configuration and runtime state rollback completed and verified.');
    ExistingServiceRollbackRequired := False;
    if not DeleteFile(ServiceSnapshotPath) then
      Log('Verified SCM rollback completed, but its temporary snapshot could not be removed.');
  end
  else if ServiceConfigurationAttempted then
  begin
    if (not RunMaintenance(HelperPath,
        'service-delete --service-binary "' + InstalledServiceBinaryPath +
        '" ' + MaintenanceTimeoutArguments, ResultCode)) or
        (ResultCode <> 0) then
      ReportRollbackFailure(
        'Newly-created service deletion after setup failure', ResultCode)
    else
      Log('The service created by this failed install was removed and verified absent.');
  end
  else
    Log('No service mutation was attempted; rollback will not delete a service.');
end;

function InitializeUninstall: Boolean;
begin
  Result := False;
  if not FileExists(InstalledMaintenancePath) then
  begin
    SuppressibleMsgBox(
      '缺少 DuskFlowFence 维护组件。为避免在网络仍被修改时移除服务，请先重新安装同版本后再卸载。',
      mbCriticalError, MB_OK, IDOK);
    Exit;
  end;

  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;

  { InitializeUninstall runs before Inno displays its confirmation prompt.
    Do not mutate the service until the user has confirmed and usUninstall
    begins, while every installed helper is still present. }
  if (not RunMaintenance(InstalledMaintenancePath,
      'service-stop ' + MaintenanceTimeoutArguments, ResultCode)) or
      (ResultCode <> 0) then
  begin
    SuppressibleMsgBox(Format(
      'DuskFlowFence 服务未能安全停止并完成网络恢复（错误 %d）。卸载已阻止，不会强制删除服务。', [ResultCode]),
      mbCriticalError, MB_OK, IDOK);
    Abort;
  end;

  if (not RunMaintenance(InstalledMaintenancePath,
      'service-delete --service-binary "' + InstalledServiceBinaryPath +
      '" ' + MaintenanceTimeoutArguments, ResultCode)) or
      (ResultCode <> 0) then
  begin
    SuppressibleMsgBox(Format(
      '无法移除已经停止的 DuskFlowFence 服务（错误 %d）。卸载已阻止。', [ResultCode]),
      mbCriticalError, MB_OK, IDOK);
    Abort;
  end;
end;
