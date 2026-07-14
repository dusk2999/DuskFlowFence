using System.Windows;
using DuskFlowFence.App.Core;

namespace DuskFlowFence.App;

public partial class MobileOutageWindow : Window
{
    public MobileOutageWindow()
    {
        InitializeComponent();
    }

    public MobileOutageChoice Choice { get; private set; } =
        MobileOutageChoice.ContinueBlocking;

    private void OnAllowCampus(object sender, RoutedEventArgs eventArgs)
    {
        Choice = MobileOutageChoice.AllowCampusForThisOutage;
        DialogResult = true;
    }

    private void OnContinueBlocking(object sender, RoutedEventArgs eventArgs)
    {
        Choice = MobileOutageChoice.ContinueBlocking;
        DialogResult = true;
    }

    private void OnNetworkSettings(object sender, RoutedEventArgs eventArgs)
    {
        Choice = MobileOutageChoice.OpenNetworkSettings;
        DialogResult = true;
    }
}
