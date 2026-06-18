using System.Windows;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }
}
