using System.Windows;

namespace DuskFlowFence.App;

public partial class CampusRiskConfirmationWindow : Window
{
    public CampusRiskConfirmationWindow()
    {
        InitializeComponent();
    }

    private void OnAcknowledgementChanged(object sender, RoutedEventArgs eventArgs)
    {
        ConfirmButton.IsEnabled = RiskAcknowledgement.IsChecked == true;
    }

    private void OnConfirm(object sender, RoutedEventArgs eventArgs)
    {
        DialogResult = true;
    }
}
