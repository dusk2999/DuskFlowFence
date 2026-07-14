using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Authentication;
using DuskFlowFence.Network.Abstractions;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
public sealed partial class WindowsInterfaceProbe : IInterfaceProbe
{
    private static readonly TimeSpan MaximumProbeTimeout = TimeSpan.FromSeconds(30);
    private const SocketOptionName UnicastInterfaceOption = (SocketOptionName)31;

    public async ValueTask<InterfaceProbeResult> ProbeIcmpAsync(
        IcmpProbeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Binding);
        ArgumentNullException.ThrowIfNull(request.Target);

        var validation = ValidateTimeout(request.Timeout);
        if (validation is not null)
        {
            return validation;
        }

        if (request.Target.AddressFamily != AddressFamily.InterNetwork)
        {
            return Failure(InterfaceProbeOutcome.UnsupportedAddressFamily);
        }

        var source = request.Binding.Ipv4SourceAddress;
        if (source is null || source.AddressFamily != AddressFamily.InterNetwork)
        {
            return Failure(InterfaceProbeOutcome.SourceAddressUnavailable);
        }

        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return await Task.Run(
                    () => ProbeIpv4Icmp(source, request.Target, request.Timeout),
                    CancellationToken.None)
                .WaitAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Failure(InterfaceProbeOutcome.Cancelled);
        }
    }

    public async ValueTask<InterfaceProbeResult> ProbeHttpsAsync(
        HttpsProbeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Binding);
        ArgumentNullException.ThrowIfNull(request.Uri);

        var validation = ValidateHttpsRequest(request);
        if (validation is not null)
        {
            return validation;
        }

        InterfaceProbeResult? lastFailure = null;
        foreach (var remoteAddress in request.PinnedAddresses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var source = request.Binding.GetSourceAddress(remoteAddress.AddressFamily);
            var interfaceIndex = request.Binding.GetInterfaceIndex(
                remoteAddress.AddressFamily);
            if (source is null || interfaceIndex is null)
            {
                lastFailure = Failure(
                    InterfaceProbeOutcome.SourceAddressUnavailable,
                    remoteAddress);
                continue;
            }

            var result = await ProbeHttpsAddressAsync(
                request,
                source,
                interfaceIndex.Value,
                remoteAddress,
                cancellationToken).ConfigureAwait(false);
            if (result.Succeeded)
            {
                return result;
            }

            lastFailure = result;
        }

        return lastFailure ?? Failure(InterfaceProbeOutcome.InvalidRequest);
    }

    private static InterfaceProbeResult ProbeIpv4Icmp(
        IPAddress source,
        IPAddress target,
        TimeSpan timeout)
    {
        using var handle = SafeIcmpHandle.Create();
        if (handle.IsInvalid)
        {
            return Failure(
                InterfaceProbeOutcome.TransportFailure,
                target,
                "icmp-handle");
        }

        var requestData = "DuskFlowFence"u8.ToArray();
        var replySize = 64 + requestData.Length;
        var replyBuffer = Marshal.AllocHGlobal(replySize);
        try
        {
            var stopwatch = Stopwatch.StartNew();
            var replies = IcmpSendEcho2Ex(
                handle.DangerousGetHandle(),
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                ToIpv4Native(source),
                ToIpv4Native(target),
                requestData,
                checked((ushort)requestData.Length),
                IntPtr.Zero,
                replyBuffer,
                checked((uint)replySize),
                checked((uint)timeout.TotalMilliseconds));
            stopwatch.Stop();

            if (replies == 0)
            {
                var error = Marshal.GetLastWin32Error();
                return error == 11010
                    ? new InterfaceProbeResult(
                        InterfaceProbeOutcome.TimedOut,
                        stopwatch.Elapsed,
                        target,
                        ErrorCode: "icmp-timeout")
                    : new InterfaceProbeResult(
                        InterfaceProbeOutcome.TransportFailure,
                        stopwatch.Elapsed,
                        target,
                        ErrorCode: $"icmp-{error}");
            }

            var status = unchecked((uint)Marshal.ReadInt32(replyBuffer, 4));
            return status == 0
                ? new InterfaceProbeResult(
                    InterfaceProbeOutcome.Succeeded,
                    stopwatch.Elapsed,
                    target)
                : new InterfaceProbeResult(
                    status == 11010
                        ? InterfaceProbeOutcome.TimedOut
                        : InterfaceProbeOutcome.DestinationUnreachable,
                    stopwatch.Elapsed,
                    target,
                    ErrorCode: $"icmp-status-{status}");
        }
        finally
        {
            Marshal.FreeHGlobal(replyBuffer);
        }
    }

    private static async Task<InterfaceProbeResult> ProbeHttpsAddressAsync(
        HttpsProbeRequest request,
        IPAddress sourceAddress,
        int interfaceIndex,
        IPAddress remoteAddress,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeoutSource.CancelAfter(request.Timeout);
        var token = timeoutSource.Token;

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = request.Timeout,
            UseCookies = false,
            UseProxy = false,
        };
        handler.ConnectCallback = async (_, connectToken) =>
        {
            var socket = new Socket(
                remoteAddress.AddressFamily,
                SocketType.Stream,
                ProtocolType.Tcp);
            try
            {
                BindSocket(socket, sourceAddress, interfaceIndex);
                await socket.ConnectAsync(
                    new IPEndPoint(remoteAddress, request.Uri.Port),
                    connectToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        };

        using var client = new HttpClient(handler)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var message = new HttpRequestMessage(HttpMethod.Get, request.Uri);
        try
        {
            using var response = await client.SendAsync(
                message,
                HttpCompletionOption.ResponseHeadersRead,
                token).ConfigureAwait(false);
            stopwatch.Stop();
            var status = (int)response.StatusCode;
            return new InterfaceProbeResult(
                request.AcceptedStatusCodes.Contains(status)
                    ? InterfaceProbeOutcome.Succeeded
                    : InterfaceProbeOutcome.UnexpectedHttpStatus,
                stopwatch.Elapsed,
                remoteAddress,
                status,
                request.AcceptedStatusCodes.Contains(status)
                    ? null
                    : "http-status");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new InterfaceProbeResult(
                InterfaceProbeOutcome.Cancelled,
                stopwatch.Elapsed,
                remoteAddress,
                ErrorCode: "cancelled");
        }
        catch (OperationCanceledException)
        {
            return new InterfaceProbeResult(
                InterfaceProbeOutcome.TimedOut,
                stopwatch.Elapsed,
                remoteAddress,
                ErrorCode: "https-timeout");
        }
        catch (HttpRequestException exception)
            when (exception.InnerException is AuthenticationException)
        {
            return new InterfaceProbeResult(
                InterfaceProbeOutcome.TlsFailure,
                stopwatch.Elapsed,
                remoteAddress,
                ErrorCode: "tls-authentication");
        }
        catch (HttpRequestException exception)
            when (exception.InnerException is SocketException socketException)
        {
            return new InterfaceProbeResult(
                MapSocketError(socketException.SocketErrorCode),
                stopwatch.Elapsed,
                remoteAddress,
                ErrorCode: $"socket-{socketException.SocketErrorCode}");
        }
        catch (HttpRequestException)
        {
            return new InterfaceProbeResult(
                InterfaceProbeOutcome.TransportFailure,
                stopwatch.Elapsed,
                remoteAddress,
                ErrorCode: "https-transport");
        }
    }

    private static void BindSocket(
        Socket socket,
        IPAddress sourceAddress,
        int interfaceIndex)
    {
        if (sourceAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            socket.SetSocketOption(
                SocketOptionLevel.IP,
                UnicastInterfaceOption,
                IPAddress.HostToNetworkOrder(interfaceIndex));
        }
        else if (sourceAddress.AddressFamily == AddressFamily.InterNetworkV6)
        {
            socket.SetSocketOption(
                SocketOptionLevel.IPv6,
                UnicastInterfaceOption,
                interfaceIndex);
        }
        else
        {
            throw new NotSupportedException("Only IPv4 and IPv6 are supported.");
        }

        socket.Bind(new IPEndPoint(sourceAddress, 0));
    }

    private static InterfaceProbeResult? ValidateHttpsRequest(
        HttpsProbeRequest request)
    {
        if (!request.Uri.IsAbsoluteUri
            || !string.Equals(
                request.Uri.Scheme,
                Uri.UriSchemeHttps,
                StringComparison.OrdinalIgnoreCase)
            || request.Uri.Port <= 0
            || request.PinnedAddresses.IsDefaultOrEmpty
            || request.PinnedAddresses.Any(static address =>
                address.AddressFamily is not AddressFamily.InterNetwork
                    and not AddressFamily.InterNetworkV6)
            || request.AcceptedStatusCodes.Count == 0)
        {
            return Failure(InterfaceProbeOutcome.InvalidRequest);
        }

        return ValidateTimeout(request.Timeout);
    }

    private static InterfaceProbeResult? ValidateTimeout(TimeSpan timeout)
    {
        return timeout <= TimeSpan.Zero || timeout > MaximumProbeTimeout
            ? Failure(InterfaceProbeOutcome.InvalidRequest)
            : null;
    }

    private static InterfaceProbeOutcome MapSocketError(SocketError error)
    {
        return error is SocketError.HostUnreachable
            or SocketError.NetworkUnreachable
            or SocketError.ConnectionRefused
            ? InterfaceProbeOutcome.DestinationUnreachable
            : InterfaceProbeOutcome.TransportFailure;
    }

    private static InterfaceProbeResult Failure(
        InterfaceProbeOutcome outcome,
        IPAddress? remoteAddress = null,
        string? errorCode = null)
    {
        return new InterfaceProbeResult(
            outcome,
            TimeSpan.Zero,
            remoteAddress,
            ErrorCode: errorCode);
    }

    private static uint ToIpv4Native(IPAddress address)
    {
        return BitConverter.ToUInt32(address.GetAddressBytes());
    }

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial IntPtr IcmpCreateFile();

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint IcmpSendEcho2Ex(
        IntPtr icmpHandle,
        IntPtr eventHandle,
        IntPtr apcRoutine,
        IntPtr apcContext,
        uint sourceAddress,
        uint destinationAddress,
        [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 7)] byte[] requestData,
        ushort requestSize,
        IntPtr requestOptions,
        IntPtr replyBuffer,
        uint replySize,
        uint timeout);

    private sealed partial class SafeIcmpHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeIcmpHandle()
            : base(ownsHandle: true)
        {
        }

        public static SafeIcmpHandle Create()
        {
            var result = new SafeIcmpHandle();
            result.SetHandle(IcmpCreateFile());
            return result;
        }

        protected override bool ReleaseHandle()
        {
            return IcmpCloseHandle(handle);
        }

        [LibraryImport("iphlpapi.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool IcmpCloseHandle(IntPtr icmpHandle);
    }
}
