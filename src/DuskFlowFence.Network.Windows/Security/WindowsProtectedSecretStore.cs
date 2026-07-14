using System.Runtime.Versioning;
using System.Security.Cryptography;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Network.Windows.Security;

[SupportedOSPlatform("windows")]
public sealed class WindowsProtectedSecretStore : IAsyncDisposable
{
    private const int MaximumProtectedBytes = 16 * 1024;
    private static readonly byte[] OptionalEntropy = SHA256.HashData(
        "DuskFlowFence.LocalSecret.v1"u8.ToArray());
    private readonly string _path;
    private readonly IJournalFileProtector _fileProtector;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public WindowsProtectedSecretStore(
        string path,
        IJournalFileProtector fileProtector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(fileProtector);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("The secret path must be absolute.", nameof(path));
        }

        _path = Path.GetFullPath(path);
        _fileProtector = fileProtector;
    }

    public async ValueTask<byte[]> GetOrCreateAsync(
        int secretBytes,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (secretBytes is < 32 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(secretBytes));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (File.Exists(_path))
            {
                return await ReadAndUnprotectAsync(
                    secretBytes,
                    cancellationToken).ConfigureAwait(false);
            }

            return await CreateAsync(secretBytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        if (!_disposed)
        {
            _disposed = true;
            _gate.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    private async ValueTask<byte[]> ReadAndUnprotectAsync(
        int expectedBytes,
        CancellationToken cancellationToken)
    {
        var file = new FileInfo(_path);
        if (file.Length is <= 0 or > MaximumProtectedBytes)
        {
            throw new CryptographicException("The protected local secret size is invalid.");
        }

        var protectedBytes = await File.ReadAllBytesAsync(
            _path,
            cancellationToken).ConfigureAwait(false);
        byte[]? secret = null;
        try
        {
            secret = ProtectedData.Unprotect(
                protectedBytes,
                OptionalEntropy,
                DataProtectionScope.LocalMachine);
            if (secret.Length != expectedBytes)
            {
                CryptographicOperations.ZeroMemory(secret);
                throw new CryptographicException(
                    "The protected local secret has an unexpected length.");
            }

            return secret;
        }
        catch
        {
            if (secret is not null)
            {
                CryptographicOperations.ZeroMemory(secret);
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }

    private async ValueTask<byte[]> CreateAsync(
        int secretBytes,
        CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_path)
            ?? throw new InvalidOperationException("The secret directory is invalid.");
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(_path)}.{Guid.NewGuid():N}.tmp");
        var secret = RandomNumberGenerator.GetBytes(secretBytes);
        byte[]? protectedBytes = null;
        try
        {
            protectedBytes = ProtectedData.Protect(
                secret,
                OptionalEntropy,
                DataProtectionScope.LocalMachine);
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(protectedBytes, cancellationToken)
                    .ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            _fileProtector.Protect(temporaryPath);
            File.Move(temporaryPath, _path, overwrite: false);
            return secret;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
        finally
        {
            if (protectedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(protectedBytes);
            }

            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
