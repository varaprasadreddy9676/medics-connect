using System.Windows;
using System.Windows.Automation;

namespace DeviceConnect.Desktop;

internal sealed partial class MaintenanceConfirmationWindow : Window
{
    internal MaintenanceConfirmationWindow(Window owner, ServiceAction action, string pendingRecords)
    {
        var (verb, impact) = action switch
        {
            ServiceAction.Stop => ("Stop", "Device acquisition will stop until the Windows service starts again."),
            ServiceAction.Restart => ("Restart", "Device acquisition will pause while Windows restarts the service."),
            _ => throw new ArgumentOutOfRangeException(nameof(action))
        };

        InitializeComponent();
        Owner = owner;
        Title = $"{verb} Device Connect Edge";
        ActionHeading.Text = Title;
        Impact.Text = impact;
        Retention.Text = $"{pendingRecords} The encrypted journal is retained.";
        ConfirmButton.Content = $"_{verb} service";
        AutomationProperties.SetName(ConfirmButton, $"{verb} service");
        ContentRendered += (_, _) => CancelButton.Focus();
    }

    private void Confirm(object sender, RoutedEventArgs e) => DialogResult = true;
}
