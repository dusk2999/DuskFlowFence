using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Update;

public sealed record UpdatePackageInspection(
    bool IsVerified,
    string ReasonCode,
    string? ActualSha256 = null);

public sealed record UpdatePackageLeaseInspection(
    bool IsVerified,
    string ReasonCode,
    string? ActualSha256 = null,
    VerifiedUpdatePackageLease? Lease = null);

public sealed class VerifiedUpdatePackageLease : IDisposable
{
    private FileStream? _stream;
    private SafeFileHandle[]? _directoryHandles;

    internal VerifiedUpdatePackageLease(
        string packagePath,
        FileStream stream,
        SafeFileHandle[] directoryHandles)
    {
        PackagePath = packagePath;
        _stream = stream;
        _directoryHandles = directoryHandles;
    }

    public string PackagePath { get; }

    public void Dispose()
    {
        Interlocked.Exchange(ref _stream, null)?.Dispose();
        var directoryHandles = Interlocked.Exchange(ref _directoryHandles, null);
        if (directoryHandles is null)
        {
            return;
        }

        for (var index = directoryHandles.Length - 1; index >= 0; index--)
        {
            directoryHandles[index].Dispose();
        }
    }
}

public static partial class VerifiedUpdatePackageInspector
{
    public static async ValueTask<UpdatePackageInspection> InspectAsync(
        UpdateRelease release,
        string packagePath,
        CancellationToken cancellationToken = default)
    {
        var inspection = await OpenVerifiedAsync(
            release,
            packagePath,
            cancellationToken).ConfigureAwait(false);
        using (inspection.Lease)
        {
            return new(
                inspection.IsVerified,
                inspection.ReasonCode,
                inspection.ActualSha256);
        }
    }

    public static async ValueTask<UpdatePackageLeaseInspection> OpenVerifiedAsync(
        UpdateRelease release,
        string packagePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(release);
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        if (!Path.IsPathFullyQualified(packagePath)
            || !string.Equals(
                Path.GetFileName(packagePath),
                release.AssetName,
                StringComparison.Ordinal)
            || !string.Equals(
                Path.GetExtension(packagePath),
                ".exe",
                StringComparison.OrdinalIgnoreCase))
        {
            return new(false, "update.package-path-invalid");
        }

        var fullPath = Path.GetFullPath(packagePath);
        var directory = Path.GetDirectoryName(fullPath);
        if (!OperatingSystem.IsWindows()
            || directory is null
            || !Directory.Exists(directory)
            || !File.Exists(fullPath))
        {
            return new(false, "update.package-file-invalid");
        }

        FileStream? stream = null;
        SafeFileHandle[]? directoryHandles = null;
        try
        {
            directoryHandles = PinDirectoryChain(directory);
            stream = OpenPinnedRegularFile(fullPath);
            if (stream.Length != release.AssetSize)
            {
                return new(false, "update.package-size-mismatch");
            }

            var actualHash = Convert.ToHexString(
                await SHA256.HashDataAsync(stream, cancellationToken)
                    .ConfigureAwait(false));
            if (!string.Equals(
                actualHash,
                release.Sha256,
                StringComparison.Ordinal))
            {
                return new(false, "update.package-hash-mismatch", actualHash);
            }

            var lease = new VerifiedUpdatePackageLease(
                fullPath,
                stream,
                directoryHandles);
            stream = null;
            directoryHandles = null;
            return new(true, "update.package-verified", actualHash, lease);
        }
        catch (Exception exception) when (
            exception is IOException
                or UnauthorizedAccessException
                or Win32Exception
                or UpdateVerificationException)
        {
            return new(false, "update.package-read-failed");
        }
        finally
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            DisposeHandles(directoryHandles);
        }
    }

    private static SafeFileHandle[] PinDirectoryChain(string directory)
    {
        var root = Path.GetPathRoot(directory);
        if (string.IsNullOrWhiteSpace(root))
        {
            throw new UpdateVerificationException(
                "The update directory has no stable volume root.");
        }

        var handles = new List<SafeFileHandle>();
        try
        {
            var current = root;
            handles.Add(OpenPinnedDirectory(current));
            var relative = Path.GetRelativePath(root, directory);
            foreach (var component in relative.Split(
                         [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                         StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, component);
                handles.Add(OpenPinnedDirectory(current));
            }

            return [.. handles];
        }
        catch
        {
            DisposeHandles([.. handles]);
            throw;
        }
    }

    private static SafeFileHandle OpenPinnedDirectory(string path)
    {
        var handle = NativeMethods.CreateFile(
            path,
            NativeMethods.FileReadAttributes,
            NativeMethods.FileShareRead | NativeMethods.FileShareWrite,
            IntPtr.Zero,
            NativeMethods.OpenExisting,
            NativeMethods.FileFlagBackupSemantics
                | NativeMethods.FileFlagOpenReparsePoint,
            IntPtr.Zero);
        try
        {
            ValidateHandle(handle, expectDirectory: true);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static FileStream OpenPinnedRegularFile(string path)
    {
        var handle = NativeMethods.CreateFile(
            path,
            NativeMethods.GenericRead,
            NativeMethods.FileShareRead,
            IntPtr.Zero,
            NativeMethods.OpenExisting,
            NativeMethods.FileFlagOpenReparsePoint
                | NativeMethods.FileFlagSequentialScan,
            IntPtr.Zero);
        try
        {
            ValidateHandle(handle, expectDirectory: false);
            return new FileStream(handle, FileAccess.Read, 64 * 1024, isAsync: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static void ValidateHandle(
        SafeFileHandle handle,
        bool expectDirectory)
    {
        if (handle.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        if (!NativeMethods.GetFileInformationByHandle(handle, out var information))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var attributes = information.FileAttributes;
        var isDirectory = (attributes & NativeMethods.FileAttributeDirectory) != 0;
        if (isDirectory != expectDirectory
            || (attributes & NativeMethods.FileAttributeReparsePoint) != 0)
        {
            throw new UpdateVerificationException(
                "The update path contains an unexpected file type or reparse point.");
        }
    }

    private static void DisposeHandles(SafeFileHandle[]? handles)
    {
        if (handles is null)
        {
            return;
        }

        for (var index = handles.Length - 1; index >= 0; index--)
        {
            handles[index].Dispose();
        }
    }

    private static partial class NativeMethods
    {
        internal const uint GenericRead = 0x80000000;
        internal const uint FileReadAttributes = 0x00000080;
        internal const uint FileShareRead = 0x00000001;
        internal const uint FileShareWrite = 0x00000002;
        internal const uint OpenExisting = 3;
        internal const uint FileAttributeDirectory = 0x00000010;
        internal const uint FileAttributeReparsePoint = 0x00000400;
        internal const uint FileFlagOpenReparsePoint = 0x00200000;
        internal const uint FileFlagBackupSemantics = 0x02000000;
        internal const uint FileFlagSequentialScan = 0x08000000;

        [LibraryImport(
            "kernel32.dll",
            EntryPoint = "CreateFileW",
            SetLastError = true,
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeFileHandle CreateFile(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool GetFileInformationByHandle(
            SafeFileHandle file,
            out ByHandleFileInformation information);

        [StructLayout(LayoutKind.Sequential)]
        internal struct ByHandleFileInformation
        {
            internal uint FileAttributes;
            private readonly FileTime _creationTime;
            private readonly FileTime _lastAccessTime;
            private readonly FileTime _lastWriteTime;
            private readonly uint _volumeSerialNumber;
            private readonly uint _fileSizeHigh;
            private readonly uint _fileSizeLow;
            private readonly uint _numberOfLinks;
            private readonly uint _fileIndexHigh;
            private readonly uint _fileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private readonly struct FileTime
        {
            private readonly uint _lowDateTime;
            private readonly uint _highDateTime;
        }
    }
}
