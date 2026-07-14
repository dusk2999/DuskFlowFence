using System.Security.Cryptography;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Service.Observation;

public sealed record NetworkMemoryMatch(
    RememberedInterfaceRole Role,
    bool MatchesCampusFingerprint,
    bool MatchesMobileFingerprint);

public interface INetworkMemoryLookup
{
    NetworkMemoryMatch Match(NetworkInterfaceSnapshot snapshot);
}

public sealed class EmptyNetworkMemoryLookup : INetworkMemoryLookup
{
    public NetworkMemoryMatch Match(NetworkInterfaceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return new NetworkMemoryMatch(
            RememberedInterfaceRole.None,
            MatchesCampusFingerprint: false,
            MatchesMobileFingerprint: false);
    }
}

public sealed class NetworkFingerprintFactory
{
    private readonly byte[] _key;

    public NetworkFingerprintFactory(ReadOnlySpan<byte> key)
    {
        if (key.Length < 32)
        {
            throw new ArgumentException(
                "The local fingerprint key must contain at least 256 bits.",
                nameof(key));
        }

        _key = key.ToArray();
    }

    public NetworkFingerprint Create(
        NetworkInterfaceSnapshot snapshot,
        NetworkMediaType mediaType)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var macHash = snapshot.PhysicalAddress.IsDefaultOrEmpty
            ? null
            : Convert.ToHexString(HMACSHA256.HashData(
                _key,
                snapshot.PhysicalAddress.AsSpan()));
        var gatewayPrefix = snapshot.GatewayAddresses
            .OrderBy(static address => address.AddressFamily)
            .Select(static address => address.ToString())
            .FirstOrDefault();

        return new NetworkFingerprint(
            PnpInstanceIdHash: null,
            macHash,
            mediaType,
            snapshot.Ssid,
            gatewayPrefix);
    }
}
