using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

internal enum CaptureMaintenanceState { None, Held, Invalid }

internal static class WindowsCaptureMaintenance
{
    private static string HoldPath => Path.Combine(InstallerStorage.ConfigDirectory, "capture-maintenance.hold");

    internal static CaptureMaintenanceState Read(string expectedAssignment)
    {
        try
        {
            InstallerStorage.VerifyConfiguration(HoldPath);
            using var input = new FileStream(HoldPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length != 64)
                return CaptureMaintenanceState.Invalid;
            Span<byte> bytes = stackalloc byte[64];
            input.ReadExactly(bytes);
            return Parse(bytes, expectedAssignment);
        }
        catch (FileNotFoundException)
        {
            return CaptureMaintenanceState.None;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return CaptureMaintenanceState.Invalid;
        }
    }

    internal static CaptureMaintenanceState Parse(ReadOnlySpan<byte> contents, string expectedAssignment)
    {
        var assignment = Encoding.ASCII.GetString(contents);
        return WireJson.IsDigest(assignment) && assignment == expectedAssignment
            ? CaptureMaintenanceState.Held : CaptureMaintenanceState.Invalid;
    }

    internal static int Set(string assignment, bool hold)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!WireJson.IsDigest(assignment) ||
            !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.Error.WriteLine("Use an elevated administrator and the approved assignment SHA-256.");
            return 2;
        }

        try
        {
            switch (Read(assignment))
            {
                case CaptureMaintenanceState.Invalid:
                    Console.Error.WriteLine("CAPTURE_MAINTENANCE_HOLD_REFUSED");
                    return 1;
                case CaptureMaintenanceState.Held when !hold:
                    File.Delete(HoldPath);
                    break;
                case CaptureMaintenanceState.None when hold:
                    StoreHold(assignment);
                    break;
            }
            Console.WriteLine(hold ? "CAPTURE_MAINTENANCE_HOLD_REQUESTED" : "CAPTURE_MAINTENANCE_HOLD_RELEASED");
            return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or IdentityNotMappedException)
        {
            Console.Error.WriteLine("CAPTURE_MAINTENANCE_HOLD_UNAVAILABLE");
            return 1;
        }
    }

    private static void StoreHold(string assignment)
    {
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var service = new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName).Translate(typeof(SecurityIdentifier));
        var permissions = new FileSecurity();
        permissions.SetOwner(admins);
        permissions.SetAccessRuleProtection(true, false);
        permissions.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
        permissions.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
        permissions.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.Read, AccessControlType.Allow));
        var temporary = HoldPath + "." + Guid.NewGuid().ToString("N");
        try
        {
            using (var output = new FileInfo(temporary).Create(FileMode.CreateNew, FileSystemRights.Write,
                FileShare.None, 4096, FileOptions.None, permissions))
            {
                output.Write(Encoding.ASCII.GetBytes(assignment));
                output.Flush(flushToDisk: true);
            }
            InstallerStorage.VerifyConfiguration(temporary);
            File.Move(temporary, HoldPath, overwrite: false);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
