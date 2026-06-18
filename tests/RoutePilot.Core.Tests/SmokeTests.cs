namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class SmokeTests
{
    [TestMethod]
    public void ProductName_IsRoutePilot()
    {
        Assert.AreEqual("RoutePilot", ProductInfo.Name);
    }
}
