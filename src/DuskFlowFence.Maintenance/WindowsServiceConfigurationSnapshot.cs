using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Maintenance;

internal sealed record WindowsServiceActionSnapshot(
    uint Type,
    uint DelayMilliseconds);

internal sealed record WindowsServiceFailureActionsSnapshot(
    uint ResetPeriodSeconds,
    string? RebootMessage,
    string? Command,
    WindowsServiceActionSnapshot[] Actions);

internal sealed record WindowsServiceConfigurationSnapshot(
    int SchemaVersion,
    string ServiceName,
    string BinaryPath,
    uint ServiceType,
    uint StartType,
    uint ErrorControl,
    string? LoadOrderGroup,
    uint TagId,
    string AccountName,
    string DisplayName,
    string? Description,
    string[] Dependencies,
    bool DelayedAutoStart,
    WindowsServiceFailureActionsSnapshot FailureActions,
    bool FailureActionsOnNonCrashFailures,
    bool WasRunning);

internal static class WindowsServiceConfigurationSnapshotContract
{
    internal const int CurrentSchemaVersion = 1;
    internal const uint ScActionRunCommand = 3;

    internal static void Validate(WindowsServiceConfigurationSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.SchemaVersion != CurrentSchemaVersion)
        {
            throw new InvalidDataException("The service snapshot schema is unsupported.");
        }

        if (!string.Equals(
                snapshot.ServiceName,
                WindowsServiceMaintenance.ServiceName,
                StringComparison.Ordinal))
        {
            throw new InvalidDataException("The service snapshot is not owned by DuskFlowFence.");
        }

        RequireBounded(snapshot.BinaryPath, nameof(snapshot.BinaryPath), allowEmpty: false);
        RequireBounded(snapshot.AccountName, nameof(snapshot.AccountName), allowEmpty: false);
        RequireBounded(snapshot.DisplayName, nameof(snapshot.DisplayName), allowEmpty: false);
        RequireBounded(snapshot.LoadOrderGroup, nameof(snapshot.LoadOrderGroup), allowEmpty: true);
        RequireBounded(snapshot.Description, nameof(snapshot.Description), allowEmpty: true);
        RequireBounded(
            snapshot.FailureActions.RebootMessage,
            nameof(snapshot.FailureActions.RebootMessage),
            allowEmpty: true);
        RequireBounded(
            snapshot.FailureActions.Command,
            nameof(snapshot.FailureActions.Command),
            allowEmpty: true);

        if (!string.Equals(snapshot.AccountName, "LocalSystem", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                "The existing service does not use LocalSystem; its unknown password cannot be captured or restored safely.");
        }

        if (snapshot.Dependencies.Length > 128 || snapshot.FailureActions.Actions.Length > 128)
        {
            throw new InvalidDataException("The service snapshot contains too many entries.");
        }

        foreach (var dependency in snapshot.Dependencies)
        {
            RequireBounded(dependency, "dependency", allowEmpty: false);
        }

        foreach (var action in snapshot.FailureActions.Actions)
        {
            if (action.Type > ScActionRunCommand)
            {
                throw new InvalidDataException("The service snapshot contains an unknown failure action.");
            }
        }
    }

    internal static bool ConfigurationEquals(
        WindowsServiceConfigurationSnapshot expected,
        WindowsServiceConfigurationSnapshot actual,
        out string mismatch)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(actual);

        if (expected.SchemaVersion != actual.SchemaVersion)
        {
            mismatch = nameof(expected.SchemaVersion);
            return false;
        }

        if (!EqualsOrdinal(expected.ServiceName, actual.ServiceName))
        {
            mismatch = nameof(expected.ServiceName);
            return false;
        }

        if (!EqualsOrdinal(expected.BinaryPath, actual.BinaryPath))
        {
            mismatch = nameof(expected.BinaryPath);
            return false;
        }

        if (expected.ServiceType != actual.ServiceType)
        {
            mismatch = nameof(expected.ServiceType);
            return false;
        }

        if (expected.StartType != actual.StartType)
        {
            mismatch = nameof(expected.StartType);
            return false;
        }

        if (expected.ErrorControl != actual.ErrorControl)
        {
            mismatch = nameof(expected.ErrorControl);
            return false;
        }

        if (!EqualsOptional(expected.LoadOrderGroup, actual.LoadOrderGroup))
        {
            mismatch = nameof(expected.LoadOrderGroup);
            return false;
        }

        if (expected.TagId != actual.TagId)
        {
            mismatch = nameof(expected.TagId);
            return false;
        }

        if (!EqualsOrdinal(expected.AccountName, actual.AccountName))
        {
            mismatch = nameof(expected.AccountName);
            return false;
        }

        if (!EqualsOrdinal(expected.DisplayName, actual.DisplayName))
        {
            mismatch = nameof(expected.DisplayName);
            return false;
        }

        if (!EqualsOptional(expected.Description, actual.Description))
        {
            mismatch = nameof(expected.Description);
            return false;
        }

        if (!expected.Dependencies.SequenceEqual(actual.Dependencies, StringComparer.Ordinal))
        {
            mismatch = nameof(expected.Dependencies);
            return false;
        }

        if (expected.DelayedAutoStart != actual.DelayedAutoStart)
        {
            mismatch = nameof(expected.DelayedAutoStart);
            return false;
        }

        if (expected.FailureActions.ResetPeriodSeconds
                != actual.FailureActions.ResetPeriodSeconds
            || !EqualsOptional(
                expected.FailureActions.RebootMessage,
                actual.FailureActions.RebootMessage)
            || !EqualsOptional(
                expected.FailureActions.Command,
                actual.FailureActions.Command)
            || !expected.FailureActions.Actions.SequenceEqual(actual.FailureActions.Actions))
        {
            mismatch = nameof(expected.FailureActions);
            return false;
        }

        if (expected.FailureActionsOnNonCrashFailures
            != actual.FailureActionsOnNonCrashFailures)
        {
            mismatch = nameof(expected.FailureActionsOnNonCrashFailures);
            return false;
        }

        mismatch = string.Empty;
        return true;
    }

    internal static bool SnapshotEquals(
        WindowsServiceConfigurationSnapshot expected,
        WindowsServiceConfigurationSnapshot actual) =>
        ConfigurationEquals(expected, actual, out _)
        && expected.WasRunning == actual.WasRunning;

    private static bool EqualsOrdinal(string left, string right) =>
        string.Equals(left, right, StringComparison.Ordinal);

    private static bool EqualsOptional(string? left, string? right) =>
        string.Equals(
            string.IsNullOrEmpty(left) ? string.Empty : left,
            string.IsNullOrEmpty(right) ? string.Empty : right,
            StringComparison.Ordinal);

    private static void RequireBounded(string? value, string name, bool allowEmpty)
    {
        if (value is null)
        {
            if (allowEmpty)
            {
                return;
            }

            throw new InvalidDataException($"The service snapshot {name} is missing.");
        }

        if ((!allowEmpty && value.Length == 0) || value.Length > 32 * 1024 || value.Contains('\0'))
        {
            throw new InvalidDataException($"The service snapshot {name} is invalid.");
        }
    }
}

internal static class WindowsServiceConfigurationSnapshotSerializer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 12,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static byte[] Serialize(WindowsServiceConfigurationSnapshot snapshot)
    {
        WindowsServiceConfigurationSnapshotContract.Validate(snapshot);
        var payload = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
        var envelope = new WindowsServiceConfigurationSnapshotEnvelope(
            snapshot,
            Convert.ToHexString(SHA256.HashData(payload)));
        return JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
    }

    internal static WindowsServiceConfigurationSnapshot Deserialize(ReadOnlySpan<byte> document)
    {
        WindowsServiceConfigurationSnapshotEnvelope envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<WindowsServiceConfigurationSnapshotEnvelope>(
                document,
                JsonOptions)
                ?? throw new InvalidDataException("The service snapshot is empty.");
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The service snapshot JSON is invalid.", exception);
        }

        WindowsServiceConfigurationSnapshotContract.Validate(envelope.Snapshot);
        var payload = JsonSerializer.SerializeToUtf8Bytes(envelope.Snapshot, JsonOptions);
        var actualHash = SHA256.HashData(payload);
        byte[] expectedHash;
        try
        {
            expectedHash = Convert.FromHexString(envelope.PayloadSha256);
        }
        catch (FormatException exception)
        {
            throw new InvalidDataException("The service snapshot digest is invalid.", exception);
        }

        if (expectedHash.Length != actualHash.Length
            || !CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
        {
            throw new InvalidDataException("The service snapshot failed its tamper check.");
        }

        return envelope.Snapshot;
    }

    private sealed record WindowsServiceConfigurationSnapshotEnvelope(
        WindowsServiceConfigurationSnapshot Snapshot,
        string PayloadSha256);
}

internal static class WindowsServiceConfigurationSnapshotStore
{
    internal const string RequiredFileName = "DuskFlowFence.service-config.rollback.json";
    private const long MaximumFileBytes = 128 * 1024;
    private static readonly SecurityIdentifier LocalSystem = new(
        WellKnownSidType.LocalSystemSid,
        null);
    private static readonly SecurityIdentifier Administrators = new(
        WellKnownSidType.BuiltinAdministratorsSid,
        null);

    internal static void WriteNew(
        string path,
        WindowsServiceConfigurationSnapshot snapshot)
    {
        var fullPath = ValidateControlledPath(path, requireFile: false);
        if (File.Exists(fullPath))
        {
            throw new IOException("The service snapshot path already exists.");
        }

        var document = WindowsServiceConfigurationSnapshotSerializer.Serialize(snapshot);
        ApplyRestrictedDirectoryAcl(Path.GetDirectoryName(fullPath)!);
        try
        {
            using (var stream = new FileStream(
                       fullPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(document);
                stream.Flush(flushToDisk: true);
            }

            ApplyRestrictedAcl(fullPath);
            _ = Read(fullPath);
        }
        catch
        {
            TryDeleteRegularFile(fullPath);
            throw;
        }
    }

    internal static WindowsServiceConfigurationSnapshot Read(string path)
    {
        var fullPath = ValidateControlledPath(path, requireFile: true);
        var file = new FileInfo(fullPath);
        if (file.Length is <= 0 or > MaximumFileBytes)
        {
            throw new InvalidDataException("The service snapshot size is invalid.");
        }

        ValidateRestrictedDirectoryAcl(file.Directory!);
        ValidateRestrictedAcl(file);
        using var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.None,
            4096,
            FileOptions.SequentialScan);
        var buffer = new byte[checked((int)stream.Length)];
        stream.ReadExactly(buffer);
        return WindowsServiceConfigurationSnapshotSerializer.Deserialize(buffer);
    }

    private static string ValidateControlledPath(string path, bool requireFile)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("The service snapshot path must be absolute.", nameof(path));
        }

        var fullPath = Path.GetFullPath(path);
        if (!string.Equals(
                Path.GetFileName(fullPath),
                RequiredFileName,
                StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"The service snapshot filename must be {RequiredFileName}.",
                nameof(path));
        }

        var tempRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
        var relative = Path.GetRelativePath(tempRoot, fullPath);
        if (Path.IsPathFullyQualified(relative)
            || relative.Equals("..", StringComparison.Ordinal)
            || relative.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "The service snapshot must be inside the current account's temporary directory.",
                nameof(path));
        }

        var parent = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException("The service snapshot parent is invalid.", nameof(path));
        if (!Directory.Exists(parent))
        {
            throw new DirectoryNotFoundException(
                "The service snapshot parent directory does not exist.");
        }

        if (string.Equals(parent, tempRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "The service snapshot must use a setup-owned temporary subdirectory.",
                nameof(path));
        }

        RejectReparsePoints(tempRoot, parent);
        if (File.Exists(fullPath)
            && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("The service snapshot is a reparse point.");
        }

        if (requireFile && !File.Exists(fullPath))
        {
            throw new FileNotFoundException("The service snapshot is missing.", fullPath);
        }

        return fullPath;
    }

    private static void RejectReparsePoints(string tempRoot, string parent)
    {
        if ((File.GetAttributes(tempRoot) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("The temporary directory is a reparse point.");
        }

        var relative = Path.GetRelativePath(tempRoot, parent);
        var current = tempRoot;
        foreach (var component in relative.Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, component);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("The service snapshot path traverses a reparse point.");
            }
        }
    }

    private static void ApplyRestrictedAcl(string path)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Administrators);
        security.AddAccessRule(CreateFullControl(LocalSystem));
        security.AddAccessRule(CreateFullControl(Administrators));
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }

    private static void ApplyRestrictedDirectoryAcl(string path)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Administrators);
        security.AddAccessRule(CreateDirectoryFullControl(LocalSystem));
        security.AddAccessRule(CreateDirectoryFullControl(Administrators));
        FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), security);
    }

    private static void ValidateRestrictedAcl(FileInfo file)
    {
        var security = FileSystemAclExtensions.GetAccessControl(
            file,
            AccessControlSections.Access | AccessControlSections.Owner);
        ValidateRestrictedSecurity(security, "service snapshot");
    }

    private static void ValidateRestrictedDirectoryAcl(DirectoryInfo directory)
    {
        var security = FileSystemAclExtensions.GetAccessControl(
            directory,
            AccessControlSections.Access | AccessControlSections.Owner);
        ValidateRestrictedSecurity(security, "service snapshot directory");
    }

    private static void ValidateRestrictedSecurity(
        FileSystemSecurity security,
        string description)
    {
        if (!security.AreAccessRulesProtected)
        {
            throw new IOException($"The {description} ACL inherits permissions.");
        }

        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner
            || !owner.Equals(Administrators))
        {
            throw new IOException($"The {description} has an unexpected owner.");
        }

        var rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        var systemAllowed = false;
        var administratorsAllowed = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.IsInherited
                || rule.AccessControlType != AccessControlType.Allow
                || rule.IdentityReference is not SecurityIdentifier sid
                || (!sid.Equals(LocalSystem) && !sid.Equals(Administrators)))
            {
                throw new IOException(
                    $"The {description} grants access to an unexpected identity.");
            }

            systemAllowed |= sid.Equals(LocalSystem)
                && (rule.FileSystemRights & FileSystemRights.FullControl)
                    == FileSystemRights.FullControl;
            administratorsAllowed |= sid.Equals(Administrators)
                && (rule.FileSystemRights & FileSystemRights.FullControl)
                    == FileSystemRights.FullControl;
        }

        if (!systemAllowed || !administratorsAllowed)
        {
            throw new IOException(
                $"The {description} ACL is missing LocalSystem or Administrators.");
        }
    }

    private static FileSystemAccessRule CreateFullControl(SecurityIdentifier sid) =>
        new(
            sid,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow);

    private static FileSystemAccessRule CreateDirectoryFullControl(SecurityIdentifier sid) =>
        new(
            sid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);

    private static void TryDeleteRegularFile(string path)
    {
        try
        {
            if (File.Exists(path)
                && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

internal enum ServiceSetupRollbackAction
{
    None,
    RestoreExistingConfiguration,
    DeleteNewlyCreatedService,
    FailMissingExistingServiceSnapshot,
}

internal static class ServiceSetupRollbackPlanner
{
    internal static ServiceSetupRollbackAction Decide(
        bool existingServiceRollbackRequired,
        bool preparedForInstall,
        bool hadExistingService,
        bool serviceConfigurationAttempted,
        bool hasExistingServiceSnapshot)
    {
        if (hadExistingService)
        {
            if (!existingServiceRollbackRequired)
            {
                return ServiceSetupRollbackAction.None;
            }

            return hasExistingServiceSnapshot
                ? ServiceSetupRollbackAction.RestoreExistingConfiguration
                : ServiceSetupRollbackAction.FailMissingExistingServiceSnapshot;
        }

        return preparedForInstall && serviceConfigurationAttempted
            ? ServiceSetupRollbackAction.DeleteNewlyCreatedService
            : ServiceSetupRollbackAction.None;
    }
}
