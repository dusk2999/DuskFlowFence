using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DuskFlowFence.App;

internal sealed record UpdatePackageAuthenticodeInspection(
    bool IsVerified,
    string ReasonCode,
    string? ActualSignerSpkiSha256 = null);

internal interface IUpdatePackageTrustSource
{
    UpdatePackageAuthenticodeInspection VerifyTrustAndReadSigner(string packagePath);
}

internal sealed class UpdatePackageAuthenticodeVerifier
{
    private readonly IUpdatePackageTrustSource _trustSource;

    public UpdatePackageAuthenticodeVerifier()
        : this(new WindowsUpdatePackageTrustSource())
    {
    }

    internal UpdatePackageAuthenticodeVerifier(IUpdatePackageTrustSource trustSource)
    {
        _trustSource = trustSource ?? throw new ArgumentNullException(nameof(trustSource));
    }

    public UpdatePackageAuthenticodeInspection Verify(
        string packagePath,
        string expectedSignerSpkiSha256)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        if (!AppUpdateConfiguration.TryNormalizeSha256(
                expectedSignerSpkiSha256,
                out var normalizedExpected))
        {
            return new(false, "update.signer-pin-invalid");
        }

        var trust = _trustSource.VerifyTrustAndReadSigner(packagePath);
        if (!trust.IsVerified
            || !AppUpdateConfiguration.TryNormalizeSha256(
                trust.ActualSignerSpkiSha256,
                out var normalizedActual))
        {
            return trust.IsVerified
                ? new(false, "update.signer-certificate-invalid")
                : trust;
        }

        var expectedBytes = Convert.FromHexString(normalizedExpected);
        var actualBytes = Convert.FromHexString(normalizedActual);
        try
        {
            return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes)
                ? new(true, "update.authenticode-verified", normalizedActual)
                : new(false, "update.signer-pin-mismatch", normalizedActual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expectedBytes);
            CryptographicOperations.ZeroMemory(actualBytes);
        }
    }
}

internal sealed partial class WindowsUpdatePackageTrustSource : IUpdatePackageTrustSource
{
    private static readonly Guid GenericVerifyV2Action = new(
        "00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public UpdatePackageAuthenticodeInspection VerifyTrustAndReadSigner(
        string packagePath)
    {
        if (!OperatingSystem.IsWindows()
            || !Path.IsPathFullyQualified(packagePath)
            || !File.Exists(packagePath))
        {
            return new(false, "update.signature-file-invalid");
        }

        var fileInfo = new WinTrustFileInfo(packagePath);
        var trustData = new WinTrustData(fileInfo.Pointer);
        try
        {
            var action = GenericVerifyV2Action;
            var status = NativeMethods.WinVerifyTrust(
                new IntPtr(-1),
                ref action,
                ref trustData);
            if (status != 0)
            {
                return new(false, "update.signature-untrusted");
            }

            var providerData = NativeMethods.WTHelperProvDataFromStateData(
                trustData.StateData);
            if (providerData == IntPtr.Zero)
            {
                return new(false, "update.signer-certificate-unavailable");
            }

            var signer = NativeMethods.WTHelperGetProvSignerFromChain(
                providerData,
                signerIndex: 0,
                counterSigner: false,
                counterSignerIndex: 0);
            if (signer == IntPtr.Zero)
            {
                return new(false, "update.signer-certificate-unavailable");
            }

            var providerCertificate = NativeMethods.WTHelperGetProvCertFromChain(
                signer,
                certificateIndex: 0);
            if (providerCertificate == IntPtr.Zero)
            {
                return new(false, "update.signer-certificate-unavailable");
            }

            var certificateHead = Marshal.PtrToStructure<CryptProviderCertificateHead>(
                providerCertificate);
            if (certificateHead.CertificateContext == IntPtr.Zero)
            {
                return new(false, "update.signer-certificate-unavailable");
            }

            var certificateContext = Marshal.PtrToStructure<CertificateContext>(
                certificateHead.CertificateContext);
            if (certificateContext.EncodedCertificate == IntPtr.Zero
                || certificateContext.EncodedCertificateSize == 0
                || certificateContext.EncodedCertificateSize > 1024 * 1024)
            {
                return new(false, "update.signer-certificate-invalid");
            }

            var encodedCertificateSize = checked(
                (int)certificateContext.EncodedCertificateSize);
            var encoded = new byte[encodedCertificateSize];
            Marshal.Copy(
                certificateContext.EncodedCertificate,
                encoded,
                startIndex: 0,
                encoded.Length);
            using var certificate = X509CertificateLoader.LoadCertificate(encoded);
            var subjectPublicKeyInfo = certificate.PublicKey.ExportSubjectPublicKeyInfo();
            try
            {
                var signerSpkiSha256 = Convert.ToHexString(
                    SHA256.HashData(subjectPublicKeyInfo));
                return new(true, "update.signature-trusted", signerSpkiSha256);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(subjectPublicKeyInfo);
            }
        }
        catch (Exception exception) when (
            exception is CryptographicException
                or DllNotFoundException
                or EntryPointNotFoundException
                or BadImageFormatException)
        {
            return new(false, "update.signature-verification-failed");
        }
        finally
        {
            if (trustData.StateData != IntPtr.Zero)
            {
                trustData.StateAction = NativeMethods.WtdStateActionClose;
                var action = GenericVerifyV2Action;
                _ = NativeMethods.WinVerifyTrust(
                    new IntPtr(-1),
                    ref action,
                    ref trustData);
            }

            fileInfo.Dispose();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct CryptProviderCertificateHead
    {
        private readonly uint _structureSize;
        internal readonly IntPtr CertificateContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct CertificateContext
    {
        private readonly uint _encodingType;
        internal readonly IntPtr EncodedCertificate;
        internal readonly uint EncodedCertificateSize;
        private readonly IntPtr _certificateInfo;
        private readonly IntPtr _certificateStore;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        internal WinTrustData(IntPtr fileInfo)
        {
            StructureSize = (uint)Marshal.SizeOf<WinTrustData>();
            PolicyCallbackData = IntPtr.Zero;
            SipClientData = IntPtr.Zero;
            UiChoice = NativeMethods.WtdUiNone;
            RevocationChecks = NativeMethods.WtdRevokeWholeChain;
            UnionChoice = NativeMethods.WtdChoiceFile;
            FileInfo = fileInfo;
            StateAction = NativeMethods.WtdStateActionVerify;
            StateData = IntPtr.Zero;
            UrlReference = IntPtr.Zero;
            ProviderFlags = NativeMethods.WtdRevocationCheckChainExcludeRoot
                | NativeMethods.WtdDisableMd2Md4;
            UiContext = NativeMethods.WtdUiContextInstall;
            SignatureSettings = IntPtr.Zero;
        }

        internal uint StructureSize;
        internal IntPtr PolicyCallbackData;
        internal IntPtr SipClientData;
        internal uint UiChoice;
        internal uint RevocationChecks;
        internal uint UnionChoice;
        internal IntPtr FileInfo;
        internal uint StateAction;
        internal IntPtr StateData;
        internal IntPtr UrlReference;
        internal uint ProviderFlags;
        internal uint UiContext;
        internal IntPtr SignatureSettings;
    }

    private sealed class WinTrustFileInfo : IDisposable
    {
        private IntPtr _filePath;
        private IntPtr _pointer;

        public WinTrustFileInfo(string packagePath)
        {
            try
            {
                _filePath = Marshal.StringToCoTaskMemUni(packagePath);
                var value = new NativeWinTrustFileInfo
                {
                    StructureSize = (uint)Marshal.SizeOf<NativeWinTrustFileInfo>(),
                    FilePath = _filePath,
                    FileHandle = IntPtr.Zero,
                    KnownSubject = IntPtr.Zero,
                };
                _pointer = Marshal.AllocCoTaskMem(
                    Marshal.SizeOf<NativeWinTrustFileInfo>());
                Marshal.StructureToPtr(value, _pointer, false);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public IntPtr Pointer => _pointer;

        public void Dispose()
        {
            var pointer = Interlocked.Exchange(ref _pointer, IntPtr.Zero);
            if (pointer != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(pointer);
            }

            var filePath = Interlocked.Exchange(ref _filePath, IntPtr.Zero);
            if (filePath != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(filePath);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeWinTrustFileInfo
        {
            internal uint StructureSize;
            internal IntPtr FilePath;
            internal IntPtr FileHandle;
            internal IntPtr KnownSubject;
        }
    }

    private static partial class NativeMethods
    {
        internal const uint WtdUiNone = 2;
        internal const uint WtdRevokeWholeChain = 1;
        internal const uint WtdChoiceFile = 1;
        internal const uint WtdStateActionVerify = 1;
        internal const uint WtdStateActionClose = 2;
        internal const uint WtdRevocationCheckChainExcludeRoot = 0x00000080;
        internal const uint WtdDisableMd2Md4 = 0x00002000;
        internal const uint WtdUiContextInstall = 1;

        [LibraryImport("wintrust.dll", SetLastError = true)]
        internal static partial int WinVerifyTrust(
            IntPtr window,
            ref Guid action,
            ref WinTrustData trustData);

        [LibraryImport("wintrust.dll")]
        internal static partial IntPtr WTHelperProvDataFromStateData(
            IntPtr stateData);

        [LibraryImport("wintrust.dll")]
        internal static partial IntPtr WTHelperGetProvSignerFromChain(
            IntPtr providerData,
            uint signerIndex,
            [MarshalAs(UnmanagedType.Bool)] bool counterSigner,
            uint counterSignerIndex);

        [LibraryImport("wintrust.dll")]
        internal static partial IntPtr WTHelperGetProvCertFromChain(
            IntPtr signer,
            uint certificateIndex);
    }
}
