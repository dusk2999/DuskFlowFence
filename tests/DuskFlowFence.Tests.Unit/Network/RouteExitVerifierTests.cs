using System.Net;
using DuskFlowFence.Network.Abstractions.Routing;

namespace DuskFlowFence.Tests.Unit.Network;

[TestClass]
public sealed class RouteExitVerifierTests
{
    [TestMethod]
    public void VerifyRequiresTheReturnedLuidIndexAndSourceToMatch()
    {
        var resolver = new StubResolver
        {
            Result = Success(42, 7, "192.0.2.10"),
        };
        var verifier = new RouteExitVerifier(resolver);

        var result = verifier.Verify(new PostConnectRouteVerificationRequest(
            42,
            7,
            IPAddress.Parse("192.0.2.10"),
            IPAddress.Parse("198.51.100.20")));

        Assert.IsTrue(result.Verified);
    }

    [TestMethod]
    public void VerifyRejectsAnInterfaceMismatchWithoutUsingAnInterfaceName()
    {
        var resolver = new StubResolver
        {
            Result = Success(99, 8, "192.0.2.10"),
        };
        var verifier = new RouteExitVerifier(resolver);

        var result = verifier.Verify(new PostConnectRouteVerificationRequest(
            42,
            7,
            IPAddress.Parse("192.0.2.10"),
            IPAddress.Parse("198.51.100.20")));

        Assert.AreEqual(RouteExitVerificationOutcome.InterfaceMismatch, result.Outcome);
    }

    [TestMethod]
    public void VerifyRejectsAConnectedSocketSourceMismatch()
    {
        var resolver = new StubResolver
        {
            Result = Success(42, 7, "192.0.2.11"),
        };
        var verifier = new RouteExitVerifier(resolver);

        var result = verifier.Verify(new PostConnectRouteVerificationRequest(
            42,
            7,
            IPAddress.Parse("192.0.2.10"),
            IPAddress.Parse("198.51.100.20")));

        Assert.AreEqual(
            RouteExitVerificationOutcome.SourceAddressMismatch,
            result.Outcome);
    }

    private static BestRouteResult Success(
        ulong luid,
        int index,
        string source)
    {
        return new BestRouteResult
        {
            Outcome = BestRouteQueryOutcome.Succeeded,
            InterfaceLuid = luid,
            InterfaceIndex = index,
            BestSourceAddress = IPAddress.Parse(source),
            DestinationPrefix = IPAddress.Any,
            PrefixLength = 0,
            NextHop = IPAddress.Parse("192.0.2.1"),
        };
    }

    private sealed class StubResolver : IBestRouteResolver
    {
        public required BestRouteResult Result { get; init; }

        public BestRouteResult GetBestRoute(BestRouteQuery query)
        {
            return Result;
        }
    }
}
