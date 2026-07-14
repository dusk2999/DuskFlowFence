using System.Security.Cryptography;
using System.Text;

namespace DuskFlowFence.DirectRelay;

public interface IRelayCredentialVerifier
{
    bool Verify(ReadOnlySpan<byte> username, ReadOnlySpan<byte> password);
}

public sealed class FixedRelayCredentialVerifier : IRelayCredentialVerifier, IDisposable
{
    private readonly byte[] _usernameHash;
    private readonly byte[] _passwordHash;
    private bool _disposed;

    private FixedRelayCredentialVerifier(ReadOnlySpan<byte> username, ReadOnlySpan<byte> password)
    {
        _usernameHash = SHA256.HashData(username);
        _passwordHash = SHA256.HashData(password);
    }

    public static FixedRelayCredentialVerifier FromTrustedChannel(
        string username,
        string password)
    {
        ValidateCredential(username, nameof(username));
        ValidateCredential(password, nameof(password));
        return new FixedRelayCredentialVerifier(
            Encoding.ASCII.GetBytes(username),
            Encoding.ASCII.GetBytes(password));
    }

    public bool Verify(ReadOnlySpan<byte> username, ReadOnlySpan<byte> password)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Span<byte> usernameHash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> passwordHash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(username, usernameHash);
        SHA256.HashData(password, passwordHash);
        var usernameMatches = CryptographicOperations.FixedTimeEquals(usernameHash, _usernameHash);
        var passwordMatches = CryptographicOperations.FixedTimeEquals(passwordHash, _passwordHash);
        CryptographicOperations.ZeroMemory(usernameHash);
        CryptographicOperations.ZeroMemory(passwordHash);
        return usernameMatches & passwordMatches;
    }

    public bool HasSameSecret(FixedRelayCredentialVerifier other)
    {
        ArgumentNullException.ThrowIfNull(other);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ObjectDisposedException.ThrowIf(other._disposed, other);
        return CryptographicOperations.FixedTimeEquals(_usernameHash, other._usernameHash)
            & CryptographicOperations.FixedTimeEquals(_passwordHash, other._passwordHash);
    }

    public override string ToString() => "FixedRelayCredentialVerifier { Secret = <redacted> }";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CryptographicOperations.ZeroMemory(_usernameHash);
        CryptographicOperations.ZeroMemory(_passwordHash);
    }

    internal static void ValidateCredential(string value, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, parameterName);
        // 32 random bytes encoded as unpadded base64url. Requiring this shape prevents
        // accidentally deploying memorable or low-length SOCKS credentials.
        if (value.Length != 43
            || value.Any(static character =>
                !(character is >= 'A' and <= 'Z'
                    or >= 'a' and <= 'z'
                    or >= '0' and <= '9'
                    or '-'
                    or '_')))
        {
            throw new ArgumentException(
                "Relay credentials must be 32 random bytes encoded as unpadded base64url.",
                parameterName);
        }
    }
}

public sealed record RelaySessionCredentialMaterial
{
    public RelaySessionCredentialMaterial(string username, string password)
    {
        FixedRelayCredentialVerifier.ValidateCredential(username, nameof(username));
        FixedRelayCredentialVerifier.ValidateCredential(password, nameof(password));
        Username = username;
        Password = password;
    }

    public string Username { get; }

    public string Password { get; }

    public static RelaySessionCredentialMaterial Generate()
    {
        Span<byte> username = stackalloc byte[32];
        Span<byte> password = stackalloc byte[32];
        RandomNumberGenerator.Fill(username);
        RandomNumberGenerator.Fill(password);
        try
        {
            return new RelaySessionCredentialMaterial(
                Base64UrlEncode(username),
                Base64UrlEncode(password));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(username);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    public override string ToString() =>
        "RelaySessionCredentialMaterial { Username = <redacted>, Password = <redacted> }";

    private static string Base64UrlEncode(ReadOnlySpan<byte> value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
