using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Ipc;

public sealed class StatusSnapshotSigner : IDisposable
{
    private static readonly JsonSerializerOptions SerializerOptions =
        CreateSerializerOptions();
    private readonly byte[] _key;
    private bool _disposed;

    public StatusSnapshotSigner(ReadOnlySpan<byte> key)
    {
        if (key.Length < 32)
        {
            throw new ArgumentException(
                "The status signing key must contain at least 256 bits.",
                nameof(key));
        }

        _key = key.ToArray();
    }

    public SignedStatusSnapshot Sign(StatusSnapshot snapshot)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(snapshot);
        var payload = JsonSerializer.SerializeToUtf8Bytes(snapshot, SerializerOptions);
        var signature = HMACSHA256.HashData(_key, payload);
        return new SignedStatusSnapshot(snapshot, Convert.ToBase64String(signature));
    }

    public bool Verify(SignedStatusSnapshot signedSnapshot)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(signedSnapshot);
        byte[] supplied;
        try
        {
            supplied = Convert.FromBase64String(signedSnapshot.Signature);
        }
        catch (FormatException)
        {
            return false;
        }

        var payload = JsonSerializer.SerializeToUtf8Bytes(
            signedSnapshot.Payload,
            SerializerOptions);
        var expected = HMACSHA256.HashData(_key, payload);
        return supplied.Length == expected.Length
            && CryptographicOperations.FixedTimeEquals(supplied, expected);
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
        }

        GC.SuppressFinalize(this);
    }

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        };
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
