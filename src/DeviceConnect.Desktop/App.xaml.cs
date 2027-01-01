using System.Windows;

namespace DeviceConnect.Desktop;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length == 0)
        {
            var window = new MainWindow();
            MainWindow = window;
            window.Show();
            return;
        }

        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        if (e.Args is ["--local-maintenance", var reference] &&
            Guid.TryParseExact(reference, "N", out var operationId) && operationId != Guid.Empty)
        {
            Shutdown(await MaintenanceRunner.RunAsync(operationId));
            return;
        }

        Shutdown(2);
    }
}
