using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

// Called only by the fixed installer preparation action after Windows authorizes the actor.
internal static class InstalledServiceConfiguration
{
    public static void Apply(SecurityIdentifier operators, bool configureDelayedStart)
    {
        const uint connect = 0x1;
        const uint changeConfigAndDacl = 0x00060002;
        var manager = OpenSCManager(null, null, connect);
        if (manager == IntPtr.Zero)
            throw Native("SCM_OPEN_MANAGER");
        try
        {
            var service = OpenService(manager, StatusPipeClient.ServiceName, changeConfigAndDacl);
            if (service == IntPtr.Zero)
                throw Native("SCM_OPEN_SERVICE");
            try
            {
                if (configureDelayedStart)
                    SetFlag(service, level: 3, "SCM_DELAYED_START");
                SetFlag(service, level: 4, "SCM_FAILURE_FLAGS");
                SetFlag(service, level: 5, "SCM_SERVICE_SID");
                var multiString = Marshal.StringToHGlobalUni("SeChangeNotifyPrivilege\0");
                try
                {
                    var privileges = new ServicePrivileges { Names = multiString };
                    if (!ChangeServicePrivileges(service, 6, ref privileges))
                        throw Native("SCM_REQUIRED_PRIVILEGES");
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
        var queryCode = Marshal.GetLastPInvokeError();
        if (unexpectedSuccess || queryCode != insufficientBuffer || length is < 20 or > 65_536)
            throw new ServicePreparationException("SCM_DACL_SIZE", unexpectedSuccess ? 0 : queryCode);

        var bytes = new byte[length];
        if (!QueryServiceObjectSecurity(service, dacl, bytes, length, out _))
            throw Native("SCM_DACL_READ");
        var descriptor = new CommonSecurityDescriptor(false, false, bytes, 0);
        if (!descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent)
            || descriptor.DiscretionaryAcl is null || !descriptor.DiscretionaryAcl.IsCanonical)
            throw new ServicePreparationException("SCM_DACL_INVALID", 1338);

        descriptor.DiscretionaryAcl.SetAccess(AccessControlType.Allow, operators,
            queryStartStop, InheritanceFlags.None, PropagationFlags.None);
        var updated = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(updated, 0);
        if (!SetServiceObjectSecurity(service, dacl, updated))
            throw Native("SCM_DACL_WRITE");
    }

    private static void SetFlag(IntPtr service, uint level, string operation)
    {
        uint enabled = 1;
        if (!ChangeServiceFlag(service, level, ref enabled))
            throw Native(operation);
    }

    private static ServicePreparationException Native(string operation) =>
        new(operation, Marshal.GetLastPInvokeError());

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

internal sealed class ServicePreparationException(string operation, int nativeCode) : Win32Exception(nativeCode)
{
    public string Operation { get; } = operation;
}
