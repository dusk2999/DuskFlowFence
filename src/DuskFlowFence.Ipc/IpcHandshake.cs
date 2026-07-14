using System.Security.Cryptography;

namespace DuskFlowFence.Ipc;

public enum HandshakeValidationCode
{
    Accepted,
    ProtocolMismatch,
    InvalidAppVersion,
    InvalidProcessIdentity,
    InvalidUserSid,
    InvalidChallenge,
}

public sealed record HandshakeValidationResult(
    HandshakeValidationCode Code,
    int? NegotiatedProtocolVersion)
{
    public bool IsAccepted => Code == HandshakeValidationCode.Accepted;
}

public static class IpcHandshake
{
    public const int ChallengeBytes = 32;
    public const int SessionNonceBytes = 32;

    public static string CreateChallenge()
    {
        return Convert.ToBase64String(
            RandomNumberGenerator.GetBytes(ChallengeBytes));
    }

    public static string CreateSessionNonce()
    {
        return Convert.ToBase64String(
            RandomNumberGenerator.GetBytes(SessionNonceBytes));
    }

    public static HandshakeValidationResult Validate(ClientHello hello)
    {
        ArgumentNullException.ThrowIfNull(hello);

        if (hello.MinimumProtocolVersion <= 0
            || hello.MaximumProtocolVersion < hello.MinimumProtocolVersion
            || hello.MinimumProtocolVersion > IpcProtocol.CurrentVersion
            || hello.MaximumProtocolVersion < IpcProtocol.CurrentVersion)
        {
            return new(
                HandshakeValidationCode.ProtocolMismatch,
                NegotiatedProtocolVersion: null);
        }

        if (string.IsNullOrWhiteSpace(hello.AppVersion)
            || hello.AppVersion.Length > 128
            || hello.AppVersion.Any(char.IsControl))
        {
            return new(
                HandshakeValidationCode.InvalidAppVersion,
                NegotiatedProtocolVersion: null);
        }

        if (hello.ProcessId <= 0 || hello.WindowsSessionId < 0)
        {
            return new(
                HandshakeValidationCode.InvalidProcessIdentity,
                NegotiatedProtocolVersion: null);
        }

        if (!IsValidSidText(hello.UserSid))
        {
            return new(
                HandshakeValidationCode.InvalidUserSid,
                NegotiatedProtocolVersion: null);
        }

        if (!IsBase64OfExactLength(hello.ClientChallenge, ChallengeBytes))
        {
            return new(
                HandshakeValidationCode.InvalidChallenge,
                NegotiatedProtocolVersion: null);
        }

        return new(
            HandshakeValidationCode.Accepted,
            IpcProtocol.CurrentVersion);
    }

    internal static bool IsBase64OfExactLength(string? value, int length)
    {
        if (string.IsNullOrWhiteSpace(value)
            || value.Length > 256)
        {
            return false;
        }

        Span<byte> decoded = stackalloc byte[length + 1];
        return Convert.TryFromBase64String(value, decoded, out var written)
            && written == length;
    }

    private static bool IsValidSidText(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)
            || value.Length > 184
            || value.Any(char.IsControl)
            || !value.StartsWith("S-1-", StringComparison.Ordinal))
        {
            return false;
        }

        var segments = value.Split('-', StringSplitOptions.None);
        if (segments.Length < 3
            || !string.Equals(segments[0], "S", StringComparison.Ordinal)
            || !string.Equals(segments[1], "1", StringComparison.Ordinal))
        {
            return false;
        }

        return segments
            .Skip(2)
            .All(segment => segment.Length > 0
                && segment.All(character => character is >= '0' and <= '9'));
    }
}
