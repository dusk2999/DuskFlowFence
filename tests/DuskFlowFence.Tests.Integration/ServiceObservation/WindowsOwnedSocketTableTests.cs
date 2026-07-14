using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class WindowsOwnedSocketTableTests
{
    [TestMethod]
    public void FindsLoopbackListenerOwnedByExactProcess()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var expected = (IPEndPoint)listener.LocalEndpoint;

        var actual = WindowsOwnedSocketTable.GetLoopbackTcpListeners(
            Environment.ProcessId);

        Assert.IsTrue(actual.Any(endpoint =>
            endpoint.Address.Equals(IPAddress.Loopback)
            && endpoint.Port == expected.Port));
        Assert.IsFalse(actual.Any(endpoint => endpoint.Port == 0));
    }
}
