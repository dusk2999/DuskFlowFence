namespace DuskFlowFence.Tests.Integration;

[TestClass]
public sealed class ArchitectureBoundaryTests
{
    [TestMethod]
    public void WindowsNetworkLayerDoesNotReferenceDesktopApp()
    {
        var references = typeof(global::DuskFlowFence.Network.Windows.AssemblyMarker)
            .Assembly
            .GetReferencedAssemblies()
            .Select(static assembly => assembly.Name)
            .ToArray();

        CollectionAssert.DoesNotContain(references, "DuskFlowFence.App");
    }

    [TestMethod]
    public void V2rayNAdapterDoesNotReferenceDesktopApp()
    {
        var references = typeof(global::DuskFlowFence.V2rayN.V7.AssemblyMarker)
            .Assembly
            .GetReferencedAssemblies()
            .Select(static assembly => assembly.Name)
            .ToArray();

        CollectionAssert.DoesNotContain(references, "DuskFlowFence.App");
    }
}
