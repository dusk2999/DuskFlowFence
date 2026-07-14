using System.Globalization;

namespace DuskFlowFence.Maintenance;

internal static class MaintenanceCommand
{
    private static readonly TimeSpan DefaultSetupTimeout = TimeSpan.FromSeconds(90);

    internal static async Task<int> RunAsync(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length > 0 && IsSetupCompatibilityCommand(args[0]))
        {
            return await RunSetupCompatibilityCommandAsync(args).ConfigureAwait(false);
        }

        await using var composition = WindowsMaintenanceComposition.Create();
        return await RunAsync(
            args,
            composition.Administrator,
            composition.Orchestrator,
            Console.Out,
            Console.Error).ConfigureAwait(false);
    }

    internal static async Task<int> RunAsync(
        string[] args,
        IAdministratorProbe administrator,
        MaintenanceOrchestrator orchestrator,
        TextWriter standardOutput,
        TextWriter standardError,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(administrator);
        ArgumentNullException.ThrowIfNull(orchestrator);
        ArgumentNullException.ThrowIfNull(standardOutput);
        ArgumentNullException.ThrowIfNull(standardError);

        if (!TryParseInvocation(args, out var invocation, out var usageError))
        {
            await standardError.WriteLineAsync(usageError).ConfigureAwait(false);
            await WriteUserUsageAsync(standardError).ConfigureAwait(false);
            return MaintenanceExitCodes.UsageOrNotAdministrator;
        }

        if (!administrator.IsAdministrator())
        {
            await standardError.WriteLineAsync(
                "需要管理员权限；本工具不会自动触发 UAC，请从管理员终端重试。")
                .ConfigureAwait(false);
            return MaintenanceExitCodes.UsageOrNotAdministrator;
        }

        try
        {
            var (exitCode, report) = await orchestrator.ExecuteAsync(
                invocation!.Command,
                cancellationToken).ConfigureAwait(false);
            await MaintenanceReportWriter.WriteAsync(
                report,
                invocation.OutputFormat,
                standardOutput).ConfigureAwait(false);
            return exitCode;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await standardError.WriteLineAsync(
                $"维护操作失败：{exception.Message}").ConfigureAwait(false);
            return MaintenanceExitCodes.Failure;
        }
    }

    private static bool TryParseInvocation(
        string[] args,
        out MaintenanceInvocation? invocation,
        out string error)
    {
        invocation = null;
        error = string.Empty;
        if (args.Length is < 1 or > 2)
        {
            error = "只接受一个命令，以及可选的 --json。";
            return false;
        }

        var command = args[0] switch
        {
            "status" => MaintenanceCommandKind.Status,
            "restore" => MaintenanceCommandKind.Restore,
            "verify-clean" => MaintenanceCommandKind.VerifyClean,
            "verify-idle" => MaintenanceCommandKind.VerifyIdle,
            _ => (MaintenanceCommandKind?)null,
        };
        if (command is null)
        {
            error = $"未知命令：{args[0]}";
            return false;
        }

        if (args.Length == 2 && !string.Equals(args[1], "--json", StringComparison.Ordinal))
        {
            error = $"未知参数：{args[1]}";
            return false;
        }

        invocation = new MaintenanceInvocation(
            command.Value,
            args.Length == 2
                ? MaintenanceOutputFormat.Json
                : MaintenanceOutputFormat.Human);
        return true;
    }

    private static async ValueTask WriteUserUsageAsync(TextWriter writer)
    {
        await writer.WriteLineAsync(
            "用法：DuskFlowFence.Maintenance status|restore|verify-clean|verify-idle [--json]")
            .ConfigureAwait(false);
    }

    private static bool IsSetupCompatibilityCommand(string value)
    {
        return value is "service-exists"
            or "service-snapshot"
            or "service-stop"
            or "service-start"
            or "service-install"
            or "service-restore-config"
            or "service-delete";
    }

    private static async Task<int> RunSetupCompatibilityCommandAsync(string[] args)
    {
        try
        {
            var command = args[0];
            var options = ParseSetupOptions(args[1..]);
            var timeout = ParseSetupTimeout(options);
            switch (command)
            {
                case "service-exists":
                    RejectUnknownSetupOptions(options, "timeout-seconds");
                    return WindowsServiceMaintenance.Exists()
                        ? SetupMaintenanceExitCodes.Success
                        : SetupMaintenanceExitCodes.ServiceDoesNotExist;
                case "service-snapshot":
                    RejectUnknownSetupOptions(options, "snapshot-file");
                    var snapshotPath = RequireSetupOption(
                        options,
                        "snapshot-file",
                        "service-snapshot");
                    var snapshot = WindowsServiceMaintenance.CaptureRecoverableConfiguration();
                    WindowsServiceConfigurationSnapshotStore.WriteNew(snapshotPath, snapshot);
                    return SetupMaintenanceExitCodes.Success;
                case "service-stop":
                    RejectUnknownSetupOptions(
                        options,
                        "timeout-seconds",
                        "snapshot-file");
                    _ = WindowsServiceMaintenance.CaptureRecoverableConfiguration();
                    WindowsServiceConfigurationSnapshot? preStopSnapshot = null;
                    string? stopSnapshotPath = null;
                    if (options.TryGetValue("snapshot-file", out stopSnapshotPath))
                    {
                        preStopSnapshot = WindowsServiceConfigurationSnapshotStore.Read(
                            stopSnapshotPath);
                    }

                    await StopRestoreAndVerifyCleanForSetupAsync(timeout)
                        .ConfigureAwait(false);
                    if (preStopSnapshot is not null)
                    {
                        var postStopSnapshot = WindowsServiceConfigurationSnapshotStore.Read(
                            stopSnapshotPath!);
                        if (!WindowsServiceConfigurationSnapshotContract.SnapshotEquals(
                                preStopSnapshot,
                                postStopSnapshot))
                        {
                            throw new InvalidDataException(
                                "The service rollback snapshot changed while the service was stopping.");
                        }

                        WindowsServiceMaintenance.VerifyConfiguration(postStopSnapshot);
                    }

                    return SetupMaintenanceExitCodes.Success;
                case "service-start":
                    RejectUnknownSetupOptions(options, "timeout-seconds");
                    _ = WindowsServiceMaintenance.CaptureRecoverableConfiguration();
                    await WindowsServiceMaintenance.StartAsync(timeout).ConfigureAwait(false);
                    return SetupMaintenanceExitCodes.Success;
                case "service-install":
                    RejectUnknownSetupOptions(
                        options,
                        "timeout-seconds",
                        "service-binary");
                    if (!options.TryGetValue("service-binary", out var serviceBinary))
                    {
                        throw new MaintenanceUsageException(
                            "service-install requires --service-binary <absolute path>.");
                    }

                    await WindowsServiceMaintenance.InstallOrUpdateAsync(
                        serviceBinary,
                        timeout).ConfigureAwait(false);
                    return SetupMaintenanceExitCodes.Success;
                case "service-restore-config":
                    RejectUnknownSetupOptions(
                        options,
                        "timeout-seconds",
                        "snapshot-file");
                    var restoreSnapshotPath = RequireSetupOption(
                        options,
                        "snapshot-file",
                        "service-restore-config");
                    var beforeRecovery = WindowsServiceConfigurationSnapshotStore.Read(
                        restoreSnapshotPath);
                    await StopRestoreAndVerifyCleanForSetupAsync(timeout)
                        .ConfigureAwait(false);
                    var afterRecovery = WindowsServiceConfigurationSnapshotStore.Read(
                        restoreSnapshotPath);
                    if (!WindowsServiceConfigurationSnapshotContract.SnapshotEquals(
                            beforeRecovery,
                            afterRecovery))
                    {
                        throw new InvalidDataException(
                            "The service rollback snapshot changed before SCM restoration.");
                    }

                    await WindowsServiceMaintenance.RestoreConfigurationAndRuntimeAsync(
                        afterRecovery,
                        timeout).ConfigureAwait(false);
                    return SetupMaintenanceExitCodes.Success;
                case "service-delete":
                    RejectUnknownSetupOptions(
                        options,
                        "timeout-seconds",
                        "service-binary");
                    var deleteServiceBinary = RequireSetupOption(
                        options,
                        "service-binary",
                        "service-delete");
                    if (!WindowsServiceMaintenance.Exists())
                    {
                        return SetupMaintenanceExitCodes.Success;
                    }

                    _ = WindowsServiceMaintenance.CaptureRecoverableConfiguration();
                    await StopRestoreAndVerifyCleanForSetupAsync(timeout)
                        .ConfigureAwait(false);
                    await WindowsServiceMaintenance.DeleteStoppedAsync(
                        deleteServiceBinary,
                        timeout)
                        .ConfigureAwait(false);
                    return SetupMaintenanceExitCodes.Success;
                default:
                    throw new MaintenanceUsageException($"Unknown command: {command}");
            }
        }
        catch (MaintenanceUsageException exception)
        {
            Console.Error.WriteLine(exception.Message);
            WriteSetupUsage();
            return SetupMaintenanceExitCodes.Usage;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine($"Maintenance setup operation failed: {exception.Message}");
            return SetupMaintenanceExitCodes.Failure;
        }
    }

    private static Dictionary<string, string> ParseSetupOptions(string[] args)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var index = 0; index < args.Length; index += 2)
        {
            var name = args[index];
            if (!name.StartsWith("--", StringComparison.Ordinal)
                || name.Length == 2
                || index + 1 >= args.Length)
            {
                throw new MaintenanceUsageException(
                    "Options must use --name value pairs.");
            }

            if (!result.TryAdd(name[2..], args[index + 1]))
            {
                throw new MaintenanceUsageException($"Duplicate option: {name}");
            }
        }

        return result;
    }

    private static async Task StopRestoreAndVerifyCleanForSetupAsync(
        TimeSpan timeout)
    {
        await using var composition = WindowsMaintenanceComposition.Create(timeout);
        if (!composition.Administrator.IsAdministrator())
        {
            throw new InvalidOperationException(
                "Administrator rights are required; automatic UAC elevation is not used.");
        }

        var safety = new SetupServiceSafetyCoordinator(composition.Orchestrator);
        _ = await safety.StopRestoreAndVerifyCleanAsync().ConfigureAwait(false);
    }

    private static TimeSpan ParseSetupTimeout(
        Dictionary<string, string> options)
    {
        if (!options.TryGetValue("timeout-seconds", out var raw))
        {
            return DefaultSetupTimeout;
        }

        if (!int.TryParse(
                raw,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var seconds)
            || seconds is < 5 or > 300)
        {
            throw new MaintenanceUsageException(
                "--timeout-seconds must be an integer between 5 and 300.");
        }

        return TimeSpan.FromSeconds(seconds);
    }

    private static void RejectUnknownSetupOptions(
        IReadOnlyDictionary<string, string> options,
        params string[] allowed)
    {
        var allowedSet = new HashSet<string>(allowed, StringComparer.Ordinal);
        var unknown = options.Keys.FirstOrDefault(key => !allowedSet.Contains(key));
        if (unknown is not null)
        {
            throw new MaintenanceUsageException($"Unknown option: --{unknown}");
        }
    }

    private static string RequireSetupOption(
        Dictionary<string, string> options,
        string name,
        string command)
    {
        if (!options.TryGetValue(name, out var value)
            || string.IsNullOrWhiteSpace(value))
        {
            throw new MaintenanceUsageException(
                $"{command} requires --{name} <absolute path>.");
        }

        return value;
    }

    private static void WriteSetupUsage()
    {
        Console.Error.WriteLine(
            "Setup usage: DuskFlowFence.Maintenance "
            + "service-exists|service-stop|service-start "
            + "[--timeout-seconds 90]");
        Console.Error.WriteLine(
            "             DuskFlowFence.Maintenance service-install "
            + "--service-binary <absolute path> [--timeout-seconds 90]");
        Console.Error.WriteLine(
            "             DuskFlowFence.Maintenance service-snapshot "
            + "--snapshot-file <absolute temporary path>");
        Console.Error.WriteLine(
            "             DuskFlowFence.Maintenance service-restore-config "
            + "--snapshot-file <absolute temporary path> [--timeout-seconds 90]");
        Console.Error.WriteLine(
            "             DuskFlowFence.Maintenance service-delete "
            + "--service-binary <absolute path> [--timeout-seconds 90]");
    }

    private sealed class MaintenanceUsageException : Exception
    {
        internal MaintenanceUsageException(string message)
            : base(message)
        {
        }
    }
}
