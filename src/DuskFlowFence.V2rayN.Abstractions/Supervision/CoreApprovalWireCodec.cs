using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.V2rayN.Abstractions.Supervision;

public static class CoreApprovalWireCodec
{
    public const int MaximumPayloadBytes = 64 * 1024;
    private const int MacBytes = 32;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16,
    };

    public static async Task WriteAsync<T>(
        Stream stream,
        T value,
        byte[] sessionKey,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(value);
        ValidateSessionKey(sessionKey);

        var payload = JsonSerializer.SerializeToUtf8Bytes(value, SerializerOptions);
        if (payload.Length is <= 0 or > MaximumPayloadBytes)
        {
            throw new CoreSupervisionException("invalid_protocol_length", "The supervision payload length is invalid.");
        }

        var prefix = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, payload.Length);
        var mac = HMACSHA256.HashData(sessionKey, payload);

        await stream.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(mac, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<T> ReadAsync<T>(
        Stream stream,
        byte[] sessionKey,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ValidateSessionKey(sessionKey);

        var prefix = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(prefix, cancellationToken).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        if (length is <= 0 or > MaximumPayloadBytes)
        {
            throw new CoreSupervisionException("invalid_protocol_length", "The supervision payload length is invalid.");
        }

        var payload = new byte[length];
        var receivedMac = new byte[MacBytes];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(receivedMac, cancellationToken).ConfigureAwait(false);

        var expectedMac = HMACSHA256.HashData(sessionKey, payload);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, receivedMac))
        {
            throw new CoreSupervisionException("invalid_protocol_mac", "The supervision payload authentication failed.");
        }

        try
        {
            return JsonSerializer.Deserialize<T>(payload, SerializerOptions)
                ?? throw new CoreSupervisionException("invalid_protocol_json", "The supervision payload is empty.");
        }
        catch (JsonException exception)
        {
            throw new CoreSupervisionException(
                "invalid_protocol_json",
                "The supervision payload is not valid protocol JSON.",
                exception);
        }
    }

    private static void ValidateSessionKey(byte[] sessionKey)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        if (sessionKey.Length < CoreSupervisionProtocol.MinimumSessionKeyBytes)
        {
            throw new CoreSupervisionException("invalid_session_key", "The supervision session key is too short.");
        }
    }
}
