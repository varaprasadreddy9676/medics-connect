using System.Diagnostics.CodeAnalysis;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace DeviceConnect.Edge.WindowsService;

internal static class OperatingIdentity
{
    public static bool TryGetServiceSid([NotNullWhen(true)] out SecurityIdentifier? serviceSid)
    {
        serviceSid = null;
        if (!WindowsServiceHelpers.IsWindowsService())
            return false;
        using var current = WindowsIdentity.GetCurrent();
        var expected = new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName)
            .Translate(typeof(SecurityIdentifier));
        if (!expected.Equals(current.User))
            return false;
        serviceSid = current.User;
        return serviceSid != null;
    }
}
