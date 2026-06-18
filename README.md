# RoutePilot

RoutePilot is a Windows desktop tool for managing a two-uplink local route setup:

- campus wired network as the default route
- phone hotspot Wi-Fi as the route for proxy node connections
- v2rayN/TUN remains responsible for application traffic classification

RoutePilot does not modify campus network behavior, obfuscate traffic, or edit v2rayN profiles in the first version.

## Build

```powershell
dotnet build RoutePilot.sln
```

## Test

```powershell
dotnet test RoutePilot.sln
```

## Run

```powershell
dotnet run --project src\RoutePilot.App\RoutePilot.App.csproj
```

Route and metric changes may require administrator permission. The first version defaults to temporary route changes and records managed routes in `%APPDATA%\RoutePilot\config.json`.
