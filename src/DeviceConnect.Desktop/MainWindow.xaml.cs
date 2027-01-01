using System.Windows;

namespace DeviceConnect.Desktop;

public partial class MainWindow : Window
{
    private readonly StatusViewModel status = new();
    private readonly CancellationTokenSource closed = new();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = status;
        Loaded += StartChecking;
        Closed += (_, _) =>
        {
            closed.Cancel();
            status.Dispose();
        };
    }

    private async void StartChecking(object sender, RoutedEventArgs args)
    {
        Loaded -= StartChecking;
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(4));
            do
            {
                if (!status.RefreshCommand.IsRunning)
                    await status.RefreshCommand.ExecuteAsync(null);
            } while (await timer.WaitForNextTickAsync(closed.Token));
        }
        catch (OperationCanceledException) when (closed.IsCancellationRequested)
        {
        }
        finally
        {
            closed.Dispose();
        }
    }
}
