# RoutePilot Build Notes

## Contents

- `RoutePilot-publish/`: published Windows desktop app
- `RoutePilot-source.zip`: source snapshot

## Verification

- `dotnet test RoutePilot.sln`
- `dotnet build RoutePilot.sln -c Release`
- `dotnet publish src\RoutePilot.App\RoutePilot.App.csproj -c Release -o outputs\RoutePilot-publish`

## Safety

RoutePilot defaults to temporary route management. Administrator permission may be required for route and metric changes. The app is designed to manage only routes recorded in its own configuration.
