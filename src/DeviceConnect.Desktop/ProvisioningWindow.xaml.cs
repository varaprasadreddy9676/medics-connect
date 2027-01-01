using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Workstation;
using Microsoft.Win32;

namespace DeviceConnect.Desktop;

public partial class ProvisioningWindow : Window
{
    private readonly bool allowed;
    private SyntheticProvisioningPackage? selected;
    private string? expectedPending;
    private static bool HasDurableBinding() => File.Exists(LocalMaintenanceContract.EffectiveAssignment) ||
        File.Exists(LocalMaintenanceContract.LegacyAssignment);

    internal ProvisioningWindow(bool authorized, string? effectivePackage)
    {
        InitializeComponent();
        var alreadyBound = !string.IsNullOrEmpty(effectivePackage) || HasDurableBinding();
        allowed = authorized && !alreadyBound &&
            File.Exists(LocalMaintenanceContract.AssignmentAuthority) &&
            Directory.Exists(LocalMaintenanceContract.ProvisioningDirectory);
        Readiness.Text = !authorized
            ? "Windows requires the Device Connect Service Operators role for first-run setup."
            : alreadyBound
                ? "A signed assignment is already effective. Its binding is retained."
                : !File.Exists(LocalMaintenanceContract.AssignmentAuthority)
                    ? "A Windows administrator must provision the approved public assignment signer."
                    : !Directory.Exists(LocalMaintenanceContract.ProvisioningDirectory)
                        ? "The installed first-run storage is unavailable. Ask your administrator to check the installation."
                        : "Choose a signed local TCP simulator package. Stop Edge in Windows service maintenance before staging it.";
        Preview.Text = "Choose a ZIP containing assignment.json, assignment.p7s, and profile-lock.json.";
        Pick.IsEnabled = allowed;
        if (allowed)
        {
            try
            {
                expectedPending = SyntheticProvisioningPackage.PendingFingerprint();
                Discard.IsEnabled = expectedPending is not null;
                if (Discard.IsEnabled)
                    Feedback.Text = "A first-run package is staged. Starting Edge verifies it again before activation.";
            }
            catch (Exception error) when (IsPackageError(error))
            {
                Pick.IsEnabled = false;
                Feedback.Text = "The staged package could not be read safely.";
            }
        }
    }

    private async void Choose(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFileDialog
        {
            Title = "Open signed simulator package",
            Filter = "Signed simulator package (*.zip)|*.zip",
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) != true)
            return;

        selected = null;
        Stage.IsEnabled = false;
        Pick.IsEnabled = false;
        try
        {
            selected = await Task.Run(() => SyntheticProvisioningPackage.Read(picker.FileName));
            var assignment = selected.Assignment;
            Preview.Text = $"Signature verified against the installed authority.\n" +
                $"Simulator: 127.0.0.1:{assignment.TcpPort}\nCloud: {assignment.CloudOrigin.GetLeftPart(UriPartial.Authority)}\n" +
                $"Generation: {assignment.Generation} · Valid through {assignment.ExpiresAtUtc.ToLocalTime():g}\n" +
                $"Package SHA-256: {selected.Fingerprint}";
            Feedback.Text = "Preflight verified the signature and profile lock. Edge checks journal and certificate availability on start.";
            Stage.IsEnabled = true;
        }
        catch (Exception error) when (IsPackageError(error))
        {
            Preview.Text = "Package preflight failed.";
            Feedback.Text = "Use a currently valid, signed synthetic package for the installed assignment authority.";
        }
        finally
        {
            Pick.IsEnabled = allowed;
        }
    }

    private void StagePackage(object sender, RoutedEventArgs args) =>
        ChangePending(package => package!.SaveAtomically(LocalMaintenanceContract.PendingAssignment, overwrite: true),
            "Package staged. Close setup and start Edge to verify the effective binding.", requiresSelection: true);

    private void DiscardPackage(object sender, RoutedEventArgs args) =>
        ChangePending(_ => File.Delete(LocalMaintenanceContract.PendingAssignment),
            "The staged package was discarded.", requiresSelection: false);

    private void ChangePending(Action<SyntheticProvisioningPackage?> change, string result, bool requiresSelection)
    {
        if (!allowed || (requiresSelection && selected is null))
            return;

        try
        {
            using var coordination = new FileStream(LocalMaintenanceContract.CoordinationPath,
                FileMode.Open, FileAccess.Read, FileShare.None);
            using var provisioning = new FileStream(LocalMaintenanceContract.ProvisioningLock,
                FileMode.Open, FileAccess.Read, FileShare.None);
            using var service = new ServiceController(StatusPipeClient.ServiceName, ".");
            if (service.Status != ServiceControllerStatus.Stopped)
            {
                Feedback.Text = "Stop Edge from Windows service maintenance before changing the staged package.";
                return;
            }

            if ((File.GetAttributes(LocalMaintenanceContract.ProvisioningDirectory) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("The pending assignment directory is invalid.");
            if (HasDurableBinding())
            {
                Feedback.Text = "A signed assignment is already effective. Its binding is retained.";
                Stage.IsEnabled = false;
                Discard.IsEnabled = false;
                return;
            }
            if (SyntheticProvisioningPackage.PendingFingerprint() != expectedPending)
            {
                Feedback.Text = "The staged package changed. Reopen setup to review the current package.";
                Stage.IsEnabled = false;
                Discard.IsEnabled = false;
                return;
            }

            change(selected);
            expectedPending = requiresSelection ? selected!.Fingerprint : null;
            Feedback.Text = result;
            Discard.IsEnabled = expectedPending is not null;
        }
        catch (Exception error) when (IsPackageError(error) || error is InvalidOperationException or Win32Exception)
        {
            Feedback.Text = "Windows refused the change or maintenance is in progress. Refresh the service status before retrying.";
        }
    }

    private static bool IsPackageError(Exception error) =>
        error is IOException or InvalidDataException or CryptographicException or UnauthorizedAccessException or JsonException or ArgumentException;
}
