using System.Security.Cryptography;
using DuskFlowFence.Network.Windows.Security;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Tests.Integration.Network;

[TestClass]
public sealed class WindowsProtectedSecretStoreTests
{
    [TestMethod]
    public async Task LocalMachineProtectedSecretIsStableAndNeverStoredAsPlaintext()
    {
        var directory = CreateTemporaryDirectory();
        var path = Path.Combine(directory, "local-secret.bin");
        try
        {
            await using var store = new WindowsProtectedSecretStore(
                path,
                new RecordingFileProtector());
            var first = await store.GetOrCreateAsync(32);
            var second = await store.GetOrCreateAsync(32);
            try
            {
                var onDisk = await File.ReadAllBytesAsync(path);
                CollectionAssert.AreEqual(first, second);
                Assert.AreEqual(-1, onDisk.AsSpan().IndexOf(first));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(first);
                CryptographicOperations.ZeroMemory(second);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public async Task CorruptProtectedSecretFailsInsteadOfSilentlyChangingFingerprintKey()
    {
        var directory = CreateTemporaryDirectory();
        var path = Path.Combine(directory, "local-secret.bin");
        try
        {
            await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(64));
            await using var store = new WindowsProtectedSecretStore(
                path,
                new RecordingFileProtector());

            await Assert.ThrowsExactlyAsync<CryptographicException>(async () =>
            {
                _ = await store.GetOrCreateAsync(32);
            });
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string CreateTemporaryDirectory()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-Secret-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private sealed class RecordingFileProtector : IJournalFileProtector
    {
        public void Protect(string path)
        {
            Assert.IsTrue(File.Exists(path));
        }
    }
}
