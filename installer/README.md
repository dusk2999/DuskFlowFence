# DuskFlowFence installer

The default release installer is built with pinned Inno Setup 6.7.3. Its
permissive license allows use for any purpose without an EULA acceptance step;
the upstream project separately requests that commercial users purchase a
license. The compiler is downloaded from the immutable upstream GitHub release,
then verified by SHA-256 and Authenticode before use.

WiX 7.0.0 was evaluated because it is the current WiX release as of July 2026.
Its binary distribution requires explicit acceptance of the WiX 7 OSMF EULA,
so it is not part of the unattended AGPL-3.0-only release pipeline. WiX 6 is also subject
to OSMF terms, while WiX 5 and WiX 3 are outside their public security-support
windows. The release build therefore does not silently accept or pass a WiX
EULA property.

Run the infrastructure checks:

```powershell
pwsh -NoProfile -File scripts/Test-ReleaseInfrastructure.ps1
```

Build a signed, non-publishable candidate from an exact clean annotated tag
already pushed to the matching `origin`:

```powershell
pwsh -NoProfile -File scripts/Build-ReleaseCandidate.ps1 `
  -Version 1.0.0 `
  -RepositoryOwner owner `
  -RepositoryName repository `
  -SignToolPath 'C:\Program Files (x86)\Windows Kits\10\bin\<sdk>\x64\signtool.exe' `
  -SignCertificateThumbprint '<40-hex SHA-1 thumbprint>' `
  -SignTimestampUrl 'https://<timestamp-service>'
```

The candidate build signs and timestamp-verifies every DuskFlowFence payload
and evidence-tool binary. Inno receives its named SignTool through `/S`, signs
the setup, and uses `SignedUninstaller=yes`; the signed uninstaller template is
retained as candidate evidence. There is no unsigned formal-release mode.

After all ten physical schema-v2 evidence manifests have been captured against
that exact candidate, `Build-Release.ps1` promotes it. Promotion validates the
remote tag, candidate, signatures, complete evidence matrix, and fresh PCAP
analysis before an atomic formal directory appears. It never rebuilds or
resigns the candidate.

The only application-update installer asset is named
`DuskFlowFence-Setup-x64.exe`. No portable or ARM64 package is produced.
Inno Setup 6 uses its compatible setup loader, while `ArchitecturesAllowed=x64os`
rejects x86 and ARM64 Windows before installation; every packaged application
payload is published and checked as AMD64.

Setup is fixed to the 64-bit `Program Files\DuskFlowFence` directory and does
not expose a directory chooser or reuse an older custom path. It explicitly
grants SYSTEM and Administrators full control. Before registering the
LocalSystem service, the maintenance helper recursively rejects reparse points,
untrusted owners, or writable unprivileged ACLs anywhere in the installed tree.
Installation succeeds only after the service keeps one PID/process-start
identity Running for at least three seconds and exposes a fresh, ACL-protected
readiness marker proving clean bootstrap recovery and first-instance IPC
ownership; a failure enters the existing SCM rollback path.

The formal release pipeline requires .NET SDK 10.0.301, pins the reviewed
Microsoft.NETCore.App and Microsoft.WindowsDesktop.App win-x64 runtime packs to
10.0.9, parses every published `.deps.json`, runs a direct and transitive NuGet
vulnerability audit, and then runs `dotnet format --verify-no-changes`, writes
separate Unit and Integration TRX files, and parses their counters. Any
`notExecuted`, `skipped`, or `inconclusive` result, or any mismatch between the
total and executed counts, fails closed before payload publication. A skipped
environment-dependent integration test is release evidence still missing, not
a passing result.

Both installer flavors include `SECURITY.md`, the Chinese user documentation,
the third-party notices, the exact redistributed .NET/Microsoft MIT and Inno
Setup license texts, and the unmodified `THIRD-PARTY-NOTICES.TXT` copied from
the actual approved .NET runtime pack.

When the real GitHub repository owner/name are not yet available, build the
separate non-publishable validation flavor instead:

```powershell
pwsh -NoProfile -File scripts/Build-LocalValidation.ps1 -Version 0.0.0
```

It rebuilds and tests the solution, publishes the same six self-contained
`win-x64` payloads without release-feed assembly metadata, and produces
`DuskFlowFence-Setup-x64-local-validation.exe`. The filename, installer UI,
version metadata, manifest, and signing notice all identify it as unsigned
local validation with the update feed disabled. It also publishes a separate,
non-installed self-contained Leak CLI below `output/tools/leak-testing`; the
recursive `SHA256SUMS.txt` covers that tool, all documentation, and the original
runtime notice. This flavor cannot be renamed, promoted, or used as formal
release evidence.
