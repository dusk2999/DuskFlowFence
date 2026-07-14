using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using DuskFlowFence.DirectRelay;

namespace DuskFlowFence.Tests.Integration.DirectRelay;

[TestClass]
public sealed class RelayConfigurationAndDnsTests
{
    private static readonly RelaySessionCredentialMaterial Credentials =
        RelaySessionCredentialMaterial.Generate();
    private static readonly int LoopbackInterfaceIndex =
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(static item =>
                item.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
            .Select(static item => item.GetIPProperties().GetIPv4Properties()?.Index)
            .First(static index => index.HasValue)!.Value;

    [TestMethod]
    public async Task RestrictedAclStrictConfigurationLoadsWithoutCliSecrets()
    {
        var path = CreateTemporaryPath();
        try
        {
            await WriteProtectedConfigurationAsync(path, CreateDocument()).ConfigureAwait(false);
            using var configuration = await RelaySessionConfigurationLoader.LoadAsync(path)
                .ConfigureAwait(false);

            Assert.AreEqual(IPAddress.Loopback, configuration.ListenEndPoint.Address);
            Assert.AreEqual(1, configuration.Policy.Generation);
            Assert.IsTrue(configuration.Policy.Enabled);
            Assert.IsTrue(configuration.CredentialVerifier.Verify(
                System.Text.Encoding.ASCII.GetBytes(Credentials.Username),
                System.Text.Encoding.ASCII.GetBytes(Credentials.Password)));
            Assert.IsFalse(configuration.ToString().Contains(Credentials.Username, StringComparison.Ordinal));
            Assert.IsFalse(configuration.ToString().Contains(Credentials.Password, StringComparison.Ordinal));

            var parsed = RelayCommandLineOptions.Parse(["--session-config", path]);
            Assert.AreEqual(path, parsed.SessionConfigurationPath);
            Assert.ThrowsExactly<RelayCommandLineException>(() =>
                RelayCommandLineOptions.Parse(
                    ["--source-address", "127.0.0.1", "--password", Credentials.Password]));
        }
        finally
        {
            DeleteIfPresent(path);
        }
    }

    [TestMethod]
    public async Task UnknownJsonPropertyAndInheritedAclAreRejected()
    {
        var unknownPath = CreateTemporaryPath();
        var inheritedPath = CreateTemporaryPath();
        try
        {
            var node = JsonSerializer.SerializeToNode(CreateDocument())!.AsObject();
            node["Unexpected"] = true;
            await File.WriteAllTextAsync(unknownPath, node.ToJsonString()).ConfigureAwait(false);
            ProtectConfigurationFile(unknownPath);
            await Assert.ThrowsExactlyAsync<RelaySessionConfigurationException>(async () =>
                await RelaySessionConfigurationLoader.LoadAsync(unknownPath).ConfigureAwait(false));

            await File.WriteAllTextAsync(
                inheritedPath,
                JsonSerializer.Serialize(CreateDocument())).ConfigureAwait(false);
            await Assert.ThrowsExactlyAsync<RelaySessionConfigurationException>(async () =>
                await RelaySessionConfigurationLoader.LoadAsync(inheritedPath).ConfigureAwait(false));
        }
        finally
        {
            DeleteIfPresent(unknownPath);
            DeleteIfPresent(inheritedPath);
        }
    }

    [TestMethod]
    public void ProductionConfigurationRequiresInterfaceAndSourceAddress()
    {
        var missingInterface = new RelayBindingConfigurationDocument
        {
            SourceAddress = "127.0.0.1",
        };
        var missingSource = new RelayBindingConfigurationDocument
        {
            InterfaceIndex = LoopbackInterfaceIndex,
        };

        Assert.ThrowsExactly<RelaySessionConfigurationException>(() =>
            missingInterface.ToBinding(AddressFamily.InterNetwork));
        Assert.ThrowsExactly<RelaySessionConfigurationException>(() =>
            missingSource.ToBinding(AddressFamily.InterNetwork));
    }

    [TestMethod]
    public async Task ProtectedPolicyFileHotSwitchRevokesOldGeneration()
    {
        var path = CreateTemporaryPath();
        try
        {
            await WriteProtectedConfigurationAsync(path, CreateDocument()).ConfigureAwait(false);
            using var baseline = await RelaySessionConfigurationLoader.LoadAsync(path).ConfigureAwait(false);
            using var manager = new RelayPolicyManager(baseline.Policy);
            using var lease = manager.Acquire();
            Assert.IsNotNull(lease);
            var monitor = new RelayPolicyFileMonitor(path, baseline, manager);
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var monitorTask = monitor.RunAsync(cancellation.Token);

            await WriteProtectedConfigurationAsync(
                path,
                CreateDocument(generation: 2, enabled: false)).ConfigureAwait(false);
            await WaitForConditionAsync(
                () => manager.CurrentGeneration == 2 && !manager.IsSuspended,
                TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            await Assert.ThrowsAsync<OperationCanceledException>(async () =>
                await Task.Delay(Timeout.InfiniteTimeSpan, lease.Revocation)
                    .WaitAsync(TimeSpan.FromSeconds(2))
                    .ConfigureAwait(false));
            Assert.IsNull(manager.Acquire());

            cancellation.Cancel();
            await Assert.ThrowsExactlyAsync<OperationCanceledException>(async () =>
                await monitorTask.ConfigureAwait(false));
        }
        finally
        {
            DeleteIfPresent(path);
        }
    }

    [TestMethod]
    public async Task BrokerResolverReturnsOnlyLoopbackBrokerAnswers()
    {
        await using var broker = await FakeDnsBroker.StartAsync().ConfigureAwait(false);
        var resolver = new BrokerDnsResolver(broker.EndPoint, TimeSpan.FromSeconds(2));

        var addresses = await resolver.ResolveAsync("example.test", CancellationToken.None)
            .ConfigureAwait(false);

        CollectionAssert.AreEquivalent(
            new[] { IPAddress.Loopback, IPAddress.IPv6Loopback },
            addresses.ToArray());
        Assert.AreEqual(2, broker.QueryCount);
    }

    [TestMethod]
    public async Task BrokerResolverFailsClosedWhenBrokerIsUnavailable()
    {
        IPEndPoint unavailable;
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            unavailable = (IPEndPoint)socket.LocalEndPoint!;
        }

        var resolver = new BrokerDnsResolver(unavailable, TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsExactlyAsync<SocketException>(async () =>
            await resolver.ResolveAsync("localhost", CancellationToken.None).ConfigureAwait(false));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new BrokerDnsResolver(
                new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53),
                TimeSpan.FromSeconds(1)));
    }

    private static RelaySessionConfigurationDocument CreateDocument(
        long generation = 1,
        bool enabled = true) => new()
        {
            SchemaVersion = 1,
            Listen = new RelayListenerConfigurationDocument
            {
                Address = "127.0.0.1",
                Port = 0,
            },
            Authentication = new RelayAuthenticationConfigurationDocument
            {
                Username = Credentials.Username,
                Password = Credentials.Password,
            },
            DnsBroker = new RelayDnsBrokerConfigurationDocument
            {
                Address = "127.0.0.1",
                Port = 5353,
                QueryTimeoutMilliseconds = 1000,
            },
            Policy = new RelayPolicyConfigurationDocument
            {
                Generation = generation,
                Enabled = enabled,
                IPv4 = enabled
                    ? new RelayBindingConfigurationDocument
                    {
                        InterfaceIndex = LoopbackInterfaceIndex,
                        SourceAddress = "127.0.0.1",
                    }
                    : null,
                IPv6 = enabled
                    ? new RelayBindingConfigurationDocument
                    {
                        InterfaceIndex = LoopbackInterfaceIndex,
                        SourceAddress = "::1",
                    }
                    : null,
            },
            Limits = new RelayLimitsConfigurationDocument
            {
                MaximumConcurrentSessions = 32,
                MaximumConcurrentUdpDatagrams = 32,
                MaximumUdpDatagramSize = 8192,
                HandshakeTimeoutMilliseconds = 2000,
                SessionIdleTimeoutMilliseconds = 5000,
                UdpResponseTimeoutMilliseconds = 1000,
            },
            PolicyReloadIntervalMilliseconds = 250,
        };

    private static async Task WriteProtectedConfigurationAsync(
        string path,
        RelaySessionConfigurationDocument document)
    {
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(document)).ConfigureAwait(false);
        ProtectConfigurationFile(path);
    }

    private static void ProtectConfigurationFile(string path)
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The test identity has no SID.");
        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            currentUser,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        if (!currentUser.Equals(localSystem))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                localSystem,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
        }

        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }

    private static string CreateTemporaryPath() =>
        Path.Combine(Path.GetTempPath(), $"duskflowfence-relay-{Guid.NewGuid():N}.json");

    private static void DeleteIfPresent(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    private static async Task WaitForConditionAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                Assert.Fail("The expected relay policy transition did not occur.");
            }

            await Task.Delay(25).ConfigureAwait(false);
        }
    }

    private sealed class FakeDnsBroker : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _loop;
        private int _queryCount;

        private FakeDnsBroker(Socket socket)
        {
            _socket = socket;
            _loop = RunAsync(_cancellation.Token);
        }

        public IPEndPoint EndPoint => (IPEndPoint)_socket.LocalEndPoint!;

        public int QueryCount => Volatile.Read(ref _queryCount);

        public static Task<FakeDnsBroker> StartAsync()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return Task.FromResult(new FakeDnsBroker(socket));
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _socket.Dispose();
            await _loop.ConfigureAwait(false);
            _cancellation.Dispose();
        }

        private async Task RunAsync(CancellationToken cancellationToken)
        {
            var buffer = new byte[4096];
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var result = await _socket.ReceiveFromAsync(
                        buffer,
                        SocketFlags.None,
                        new IPEndPoint(IPAddress.Any, 0),
                        cancellationToken).ConfigureAwait(false);
                    var query = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
                    var response = BuildResponse(query);
                    Interlocked.Increment(ref _queryCount);
                    await _socket.SendToAsync(
                        response,
                        SocketFlags.None,
                        result.RemoteEndPoint,
                        cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested
                && exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
            }
        }

        private static byte[] BuildResponse(byte[] query)
        {
            if (query.Length < 17)
            {
                throw new InvalidDataException("Test DNS query is truncated.");
            }

            var queryType = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(query.Length - 4));
            var address = queryType switch
            {
                1 => IPAddress.Loopback.GetAddressBytes(),
                28 => IPAddress.IPv6Loopback.GetAddressBytes(),
                _ => throw new InvalidDataException("Unexpected test DNS query type."),
            };
            var response = new byte[query.Length + 12 + address.Length];
            query.CopyTo(response, 0);
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), 0x8180);
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), 1);
            var answer = response.AsSpan(query.Length);
            BinaryPrimitives.WriteUInt16BigEndian(answer, 0xc00c);
            BinaryPrimitives.WriteUInt16BigEndian(answer[2..], queryType);
            BinaryPrimitives.WriteUInt16BigEndian(answer[4..], 1);
            BinaryPrimitives.WriteUInt32BigEndian(answer[6..], 60);
            BinaryPrimitives.WriteUInt16BigEndian(answer[10..], checked((ushort)address.Length));
            address.CopyTo(answer[12..]);
            return response;
        }
    }
}
