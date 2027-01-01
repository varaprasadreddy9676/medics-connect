using System.ComponentModel;
using System.Runtime.InteropServices;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

// Runs only inside the fixed Windows Installer storage action under LocalSystem.
internal static class InstalledServiceConfiguration
{
    public static void Apply()
    {
        const uint connect = 0x1;
        const uint changeConfig = 0x2;
        var manager = OpenSCManager(null, null, connect);
        if (manager == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            var service = OpenService(manager, StatusPipeClient.ServiceName, changeConfig);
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

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
