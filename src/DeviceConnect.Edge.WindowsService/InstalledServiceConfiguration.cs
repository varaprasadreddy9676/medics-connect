using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

// Runs only inside the fixed Windows Installer storage action under LocalSystem.
internal static class InstalledServiceConfiguration
{
    public static void Apply(SecurityIdentifier operators)
    {
        const uint connect = 0x1;
        const uint changeConfigAndDacl = 0x00060002;
        var manager = OpenSCManager(null, null, connect);
        if (manager == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            var service = OpenService(manager, StatusPipeClient.ServiceName, changeConfigAndDacl);
            if (service == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                SetFlag(service, level: 3); // SERVICE_CONFIG_DELAYED_AUTO_START_INFO
                SetFlag(service, level: 4); // SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
                SetFlag(service, level: 5); // SERVICE_SID_TYPE_UNRESTRICTED
                var multiString = Marshal.StringToHGlobalUni("SeChangeNotifyPrivilege\0");
                try
                {
                    var privileges = new ServicePrivileges { Names = multiString };
                    if (!ChangeServicePrivileges(service, 6, ref privileges))
                        throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
                finally
                {
                    Marshal.FreeHGlobal(multiString);
                }
                SetOperatorAccess(service, operators);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    private static void SetOperatorAccess(IntPtr service, SecurityIdentifier operators)
    {
        const uint dacl = 0x4;
        const int insufficientBuffer = 122;
        const int queryStartStop = 0x34;
        var unexpectedSuccess = QueryServiceObjectSecurity(service, dacl, null, 0, out var length);
        if (unexpectedSuccess || Marshal.GetLastPInvokeError() != insufficientBuffer || length is < 20 or > 65_536)
            throw new InvalidOperationException("The installed service access descriptor is unavailable.");

        var bytes = new byte[length];
        if (!QueryServiceObjectSecurity(service, dacl, bytes, length, out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        var descriptor = new CommonSecurityDescriptor(false, false, bytes, 0);
        if (!descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent)
            || descriptor.DiscretionaryAcl is null || !descriptor.DiscretionaryAcl.IsCanonical)
            throw new InvalidOperationException("The installed service access descriptor is not safe to update.");

        descriptor.DiscretionaryAcl.SetAccess(AccessControlType.Allow, operators,
            queryStartStop, InheritanceFlags.None, PropagationFlags.None);
        var updated = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(updated, 0);
        if (!SetServiceObjectSecurity(service, dacl, updated))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    private static void SetFlag(IntPtr service, uint level)
    {
        uint enabled = 1;
        if (!ChangeServiceFlag(service, level, ref enabled))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServicePrivileges
    {
        public IntPtr Names;
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceFlag(IntPtr service, uint level, ref uint flags);

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServicePrivileges(IntPtr service, uint level, ref ServicePrivileges privileges);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceObjectSecurity(
        IntPtr service, uint securityInformation, [Out] byte[]? descriptor, int length, out int required);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceObjectSecurity(IntPtr service, uint securityInformation, byte[] descriptor);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
