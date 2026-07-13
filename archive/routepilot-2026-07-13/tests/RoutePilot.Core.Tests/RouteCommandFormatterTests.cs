using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class RouteCommandFormatterTests
{
    [TestMethod]
    public void NewRouteCommand_UsesDestinationInterfaceNextHopAndPolicyStore()
    {
        var command = RouteCommandFormatter.NewRouteCommand("1.1.1.1/32", 12, "192.168.43.1", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "New-NetRoute");
        StringAssert.Contains(command, "-DestinationPrefix '1.1.1.1/32'");
        StringAssert.Contains(command, "-InterfaceIndex 12");
        StringAssert.Contains(command, "-NextHop '192.168.43.1'");
        StringAssert.Contains(command, "-PolicyStore ActiveStore");
    }

    [TestMethod]
    public void RemoveRouteCommand_UsesDestinationInterfaceNextHopPolicyStoreConfirmFalseAndSilentlyContinue()
    {
        var command = RouteCommandFormatter.RemoveRouteCommand("1.1.1.1/32", 12, "192.168.43.1", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "Remove-NetRoute");
        StringAssert.Contains(command, "-DestinationPrefix '1.1.1.1/32'");
        StringAssert.Contains(command, "-InterfaceIndex 12");
        StringAssert.Contains(command, "-NextHop '192.168.43.1'");
        StringAssert.Contains(command, "-PolicyStore ActiveStore");
        StringAssert.Contains(command, "-Confirm:$false");
        StringAssert.Contains(command, "-ErrorAction SilentlyContinue");
    }

    [TestMethod]
    public void SetMetricCommand_UsesInterfaceIndexIpv4AndMetric()
    {
        var command = RouteCommandFormatter.SetMetricCommand(12, 5);

        Assert.AreEqual("Set-NetIPInterface -InterfaceIndex 12 -AddressFamily IPv4 -InterfaceMetric 5", command);
    }

    [TestMethod]
    public void NewRouteCommand_EscapesSingleQuotesInDestinationAndNextHop()
    {
        var command = RouteCommandFormatter.NewRouteCommand("O'Hare/32", 12, "O'Hare", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "-DestinationPrefix 'O''Hare/32'");
        StringAssert.Contains(command, "-NextHop 'O''Hare'");
    }

    [TestMethod]
    public void RemoveRouteCommand_EscapesSingleQuotesInDestinationAndNextHop()
    {
        var command = RouteCommandFormatter.RemoveRouteCommand("O'Hare/32", 12, "O'Hare", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "-DestinationPrefix 'O''Hare/32'");
        StringAssert.Contains(command, "-NextHop 'O''Hare'");
    }
}
