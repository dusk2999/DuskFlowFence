# Third-party notices

DuskFlowFence is licensed under GNU AGPL-3.0-only. This file records build tools
and redistributable dependencies. The corresponding redistributable license
texts are included as `THIRD-PARTY-LICENSE-DOTNET-MIT.txt` and
`THIRD-PARTY-LICENSE-INNO-SETUP.txt` in the source tree, installed application,
formal release directory, local-validation directory, and SHA-256 manifest.
Release scripts also copy the unmodified `THIRD-PARTY-NOTICES.TXT` from the
actual approved Microsoft.NETCore.App win-x64 runtime pack to
`third-party/dotnet-runtime/THIRD-PARTY-NOTICES.TXT`. The installed application
and both release flavors include that original file; recursive SHA-256 manifests
cover it and every distributed document.

## .NET and Microsoft.Extensions

The self-contained Windows x64 applications include components from the .NET
runtime, Windows Desktop runtime, `Microsoft.Extensions.Hosting`,
`Microsoft.Extensions.Hosting.WindowsServices`,
`Microsoft.Win32.SystemEvents`,
`System.Security.Cryptography.ProtectedData`, and
`System.ServiceProcess.ServiceController`. Microsoft publishes these projects
under the MIT license. The exact redistributed text is in
`THIRD-PARTY-LICENSE-DOTNET-MIT.txt`. See <https://github.com/dotnet/runtime>
and <https://github.com/dotnet/runtime/blob/main/LICENSE.TXT>.

The release manifest records the exact Microsoft.NETCore.App and
Microsoft.WindowsDesktop.App runtime-pack versions selected by every published
`.deps.json`, together with the SHA-256 of the original runtime notice. A build
fails if those versions differ from the reviewed release constant.

## Inno Setup 6.7.3

The release installer is generated with Inno Setup 6.7.3. Inno Setup grants
permission to use the software for any purpose, including commercial
applications, subject to its notice and attribution conditions. The upstream
project separately requests commercial users to purchase a license. The
compiler is a build-time dependency; its setup engine is present in the
generated installer. Copyright (C) 1997-2026 Jordan Russell and portions
Copyright (C) 2000-2026 Martijn Laan. The exact redistributed text is in
`THIRD-PARTY-LICENSE-INNO-SETUP.txt`. See
<https://github.com/jrsoftware/issrc/blob/is-6_7_3/license.txt>.

## MSTest

Development and test projects use MSTest, published by Microsoft under the MIT
license. Test binaries are not included in the release installer. See
<https://github.com/microsoft/testfx>.
