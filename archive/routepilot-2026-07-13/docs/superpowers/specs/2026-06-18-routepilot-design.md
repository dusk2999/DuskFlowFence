# RoutePilot Design Spec

Date: 2026-06-18

## Purpose

RoutePilot is a Windows desktop application for managing a two-uplink local routing setup:

- Campus wired network is the normal/default route.
- Phone hotspot over Wi-Fi is the dedicated route for proxy server connections.
- v2rayN/TUN can keep doing traffic classification, while RoutePilot keeps the proxy node's real outbound connection pinned to the hotspot.

The app does not attempt to modify campus network behavior, hide traffic, or evade network policy. It is a local route manager for a user's own Windows machine.

## Target User

The target user is a Windows laptop user who often has:

- Ethernet connected to campus broadband.
- Wi-Fi connected to a phone hotspot.
- v2rayN with TUN mode enabled.
- Multiple proxy nodes, sometimes configured by domain instead of fixed IP.

The user wants a resident desktop tool that notices hotspot reconnects, gateway changes, DNS changes, and lost routes, then restores the expected routing automatically.

## Product Shape

RoutePilot is a Windows-native .NET desktop app with:

- A WPF foreground control panel.
- A tray icon for resident background operation.
- A background route supervisor running inside the user session.
- On-demand elevation only when Windows route or interface settings must be changed.

The first implementation should be a single desktop executable rather than a Windows service. A user-session tray app is easier to inspect, stop, debug, and uninstall. A Windows service can be considered later if the app must work before user login.

## Main Screens

### Dashboard

The dashboard shows the current health of the routing setup:

- Campus interface name, status, IPv4 address, gateway, metric.
- Hotspot interface name, status, IPv4 address, gateway, metric.
- Default IPv4 route and selected outgoing interface.
- Managed proxy node count.
- Number of active node IP routes.
- Last restore time and last failure.
- v2rayN, sing-box, and xray process presence.
- Windows system proxy state.
- IPv6 status warning when IPv6 is enabled but not managed.

The dashboard should avoid scare language. It should clearly say whether the desired policy is currently applied.

### Setup Wizard

The setup wizard guides the user through:

1. Select campus interface.
2. Select hotspot interface.
3. Choose default metric values.
4. Add at least one proxy node.
5. Run a dry-run validation.
6. Apply temporary routes.
7. Enable background supervision.

The wizard should show detected gateway values and warn if either selected interface has no IPv4 gateway.

### Node Manager

The node manager stores proxy node records:

- Display name.
- Hostname or IP.
- Port, optional.
- Protocol note, optional.
- Resolved IPv4 addresses.
- Last DNS refresh time.
- Last route apply result.
- Enabled/disabled state.

For hostnames, RoutePilot resolves IPv4 addresses periodically and updates managed host routes when the answer changes. The first version should ignore IPv6 routes by default and show a visible warning if a hostname resolves only to IPv6.

### Policy Page

The policy page controls how RoutePilot changes Windows networking:

- Campus interface metric target, default `10`.
- Hotspot interface metric target, default `80`.
- Route store mode:
  - Temporary, `ActiveStore`, default.
  - Persistent, `PersistentStore`, opt-in.
- DNS refresh interval, default 5 minutes.
- Supervisor interval, default 10 seconds.
- Restore on hotspot reconnect, default enabled.
- Restore on gateway change, default enabled.
- Restore on route loss, default enabled.
- Disable IPv6 warning, default false.

### Diagnostics Page

Diagnostics provides read-only checks and explicit tests:

- Current default route.
- `Find-NetRoute` equivalent for each node IP.
- TCP connectivity test to node port when a port is configured.
- DNS resolution result for each hostname.
- Windows proxy registry state.
- Running network/proxy processes.
- Recent supervisor events.

Diagnostics should distinguish three states:

- Healthy: expected route exists and uses the hotspot interface.
- Degraded: route exists but connectivity test failed.
- Misrouted: route is missing or uses the campus/default interface.

### Recovery Page

Recovery gives explicit rollback actions:

- Remove all RoutePilot-managed routes.
- Restore previous interface metrics captured before the first apply.
- Stop background supervision.
- Export logs and configuration.

Recovery must only remove routes and settings tagged or recorded by RoutePilot.

## Data Model

Configuration is stored as JSON under:

```text
%APPDATA%\RoutePilot\config.json
```

Logs are stored under:

```text
%LOCALAPPDATA%\RoutePilot\logs\
```

The app stores:

- Selected campus interface alias and interface index.
- Selected hotspot interface alias and interface index.
- Desired metrics.
- Route store mode.
- Managed node records.
- Last known original metrics.
- Managed route records.
- Supervisor settings.

Route records include destination prefix, interface index, next hop, store mode, node ID, and creation timestamp.

## Route Behavior

RoutePilot's default policy:

1. Campus Ethernet remains the Windows default route.
2. Hotspot Wi-Fi remains available but does not become the default route.
3. Each resolved proxy node IPv4 address gets a `/32` route through the hotspot gateway.
4. v2rayN/TUN can route application traffic normally, but the proxy server connection itself follows the `/32` route.

RoutePilot applies routes with Windows networking APIs when practical. If a needed API path is too slow for the first version, it can call PowerShell commands through a controlled wrapper:

- `Get-NetIPConfiguration`
- `Get-NetIPInterface`
- `Set-NetIPInterface`
- `New-NetRoute`
- `Remove-NetRoute`
- `Find-NetRoute`
- `Test-NetConnection`

All command execution must capture stdout, stderr, exit code, and timestamp.

## Background Supervisor

The supervisor runs while the tray app is active. It performs a lightweight check loop:

1. Read selected interface status and gateways.
2. If either interface is missing, pause route changes and show degraded state.
3. If hotspot gateway changed, remove stale managed routes and add new routes.
4. Refresh hostname DNS records when due.
5. Add missing managed routes.
6. Remove stale managed routes for IPs no longer resolved.
7. Verify default route still prefers campus interface.
8. Log all changes.

The loop must be idempotent. Re-running it should not create duplicate routes or repeatedly reset stable metrics.

The supervisor should use backoff after repeated failures:

- First 3 failures: retry normally.
- Next failures: slow to 30 seconds.
- When interfaces recover: immediately reconcile.

## Elevation Model

Reading state should not require elevation.

Changing metrics and routes normally requires administrator permissions. The app should:

- Detect whether it is elevated.
- For apply/restore operations, relaunch a small helper command elevated.
- Show exactly what will change before applying.
- Never request elevation for pure diagnostics.

The first implementation can use a bundled elevated PowerShell helper script. A later implementation can replace it with a small signed helper executable.

## Safety And Rollback

RoutePilot must protect the user's connectivity:

- Default to temporary `ActiveStore` route changes.
- Record original metrics before the first change.
- Never remove routes it did not create or record.
- Refuse to apply if campus and hotspot selections point to the same interface.
- Refuse to apply if the hotspot interface has no IPv4 gateway.
- Warn if the node host resolves to private, loopback, multicast, or link-local IPs.
- Treat IPv6 as unmanaged in the first version.
- Provide a one-click rollback.

If v2rayN or sing-box is stopped while Windows system proxy still points to localhost, RoutePilot should warn rather than trying to silently fix it.

## Error Handling

Errors should be actionable:

- Missing hotspot gateway: ask the user to reconnect hotspot.
- DNS failed: keep existing route until TTL refresh succeeds or the user removes the node.
- Route add failed: show command/API error and keep supervisor running in degraded state.
- Admin denied: leave diagnostics available and mark policy unapplied.
- Interface renamed: match by interface index first, then ask the user to reselect if ambiguous.

## Testing Plan

Unit-level tests:

- DNS result diffing.
- Route reconciliation decisions.
- Config load/save migration.
- Private/reserved IP validation.
- Supervisor backoff state.

Integration/manual tests:

- Apply temporary route for a test IP.
- Remove managed route and verify supervisor restores it.
- Disconnect hotspot and verify the app pauses without corrupting campus route.
- Reconnect hotspot with changed gateway and verify routes are rebuilt.
- Change a hostname's resolved IP in a mocked resolver and verify stale routes are removed.
- Roll back and verify only managed routes are removed.

## First Milestone

The first build should include:

- WPF shell with Dashboard, Nodes, Policy, Diagnostics, Recovery.
- Tray icon with Start supervision, Stop supervision, Open, Exit.
- Interface discovery.
- Node add/edit/delete.
- DNS resolve for IPv4.
- Temporary route apply and remove.
- Background route restoration.
- File logging.
- Exportable configuration and logs.

Persistent routes, Windows service mode, packaged installer, signed helper, and automatic v2rayN config integration are later milestones.

## Non-Goals

- No traffic obfuscation features.
- No campus-network detection evasion.
- No automatic modification of v2rayN profiles in the first version.
- No IPv6 route management in the first version.
- No Windows service before the tray app is stable.
