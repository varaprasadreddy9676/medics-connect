using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;
using Microsoft.Win32.SafeHandles;

internal static class ServiceOperatorProbe
{
    private const uint QueryStatus = 0x0004;
    private const uint Start = 0x0010;
    private const uint Stop = 0x0020;
    private const uint ChangeConfig = 0x0002;
    private const uint WriteDacl = 0x40000;
    private const uint WriteOwner = 0x80000;
    private const uint Delete = 0x10000;
    private const uint Running = 4;
    private const uint Stopped = 1;

    internal static void Verify(string user, string expectedSid, bool operatorExpected)
    {
        if (user.Length != 18 || !user.StartsWith("dcscm-", StringComparison.Ordinal) ||
            user[6..].Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new ArgumentException("The SCM probe requires a randomized local fixture account.");

        var sid = new SecurityIdentifier(expectedSid);
        var local = (SecurityIdentifier)new NTAccount(Environment.MachineName, user).Translate(typeof(SecurityIdentifier));
        if (!local.Equals(sid))
            throw new InvalidOperationException("The local account does not match the expected fixture SID.");

        using var token = LogonFixture(user);
        WindowsIdentity.RunImpersonated(token, () =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            var operatorSid = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
                .Translate(typeof(SecurityIdentifier));
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var principal = new WindowsPrincipal(identity);
            if (identity.User is not { } activeSid || !sid.Equals(activeSid) || identity.Groups is null || identity.Groups.Contains(administrators) ||
                principal.IsInRole(administrators) || !principal.IsInRole(users) ||
                principal.IsInRole(operatorSid) != operatorExpected || identity.Groups.Contains(operatorSid) != operatorExpected)
                throw new InvalidOperationException("The Windows token contains unexpected local role membership.");

            using var manager = OpenSCManager(null, null, 1);
            RequireHandle(manager, "SCM connect");
            RequireDenied(manager, ChangeConfig);
            RequireDenied(manager, WriteDacl);
            RequireDenied(manager, WriteOwner);
            RequireDenied(manager, Delete);

            if (!operatorExpected)
            {
                RequireDenied(manager, Start);
                RequireDenied(manager, Stop);
                Console.WriteLine("PASS ordinary local user denied DeviceConnectEdge lifecycle and write rights.");
                return;
            }

            using var service = OpenService(manager, StatusPipeClient.ServiceName, QueryStatus | Start | Stop);
            RequireHandle(service, "query/start/stop");
            RequireState(service, Running, TimeSpan.FromSeconds(20));
            if (!ControlService(service, 1, out _))
                throw Native("SCM stop");
            RequireState(service, Stopped, TimeSpan.FromSeconds(20));
            if (!StartService(service, 0, IntPtr.Zero))
                throw Native("SCM start");
            RequireState(service, Running, TimeSpan.FromSeconds(25));
            Console.WriteLine("PASS local Service Operator queried, stopped and started DeviceConnectEdge without SCM write rights.");
        });
    }

    private static SafeAccessTokenHandle LogonFixture(string user)
    {
        using var input = Console.OpenStandardInput();
        var bytes = new byte[129];
        var password = new char[129];
        GCHandle pinned = default;
        try
        {
            var count = input.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            if (count is < 24 or > 128)
                throw new InvalidDataException("Invalid fixture credential input.");
            for (var i = 0; i < count; i++)
            {
                if (bytes[i] is < 33 or > 126)
                    throw new InvalidDataException("Invalid fixture credential input.");
                password[i] = (char)bytes[i];
            }
            pinned = GCHandle.Alloc(password, GCHandleType.Pinned);
            const int interactive = 2;
            if (!LogonUser(user, Environment.MachineName, pinned.AddrOfPinnedObject(), interactive, 0, out var token))
                throw Native("fixture logon");
            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
            if (pinned.IsAllocated)
                pinned.Free();
        }
    }

    private static void RequireDenied(ScHandle manager, uint access)
    {
        using var service = OpenService(manager, StatusPipeClient.ServiceName, access);
        var error = Marshal.GetLastPInvokeError();
        if (!service.IsInvalid || error != 5)
            throw new InvalidOperationException($"Expected SCM access denial for rights mask 0x{access:x}.");
    }

    private static void RequireState(ScHandle service, uint wanted, TimeSpan time)
    {
        var start = Stopwatch.GetTimestamp();
        do
        {
            if (!QueryServiceStatus(service, out var status))
                throw Native("SCM status");
            if (status.State == wanted)
                return;
            Thread.Sleep(100);
        } while (Stopwatch.GetElapsedTime(start) < time);
        throw new InvalidOperationException($"DeviceConnectEdge did not reach SCM state {wanted} within the fixture deadline.");
    }

    private static void RequireHandle(ScHandle handle, string operation)
    {
        if (handle.IsInvalid)
            throw Native(operation);
    }

    private static Win32Exception Native(string operation) => new(Marshal.GetLastPInvokeError(), operation);

    private sealed class ScHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ScHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type, State, AcceptedControls, ExitCode, ServiceExitCode, CheckPoint, WaitHint;
    }

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string user, string domain, IntPtr password, int type, int provider,
        out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScHandle OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScHandle OpenService(ScHandle manager, string name, uint access);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(ScHandle service, out ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(ScHandle service, uint control, out ServiceStatus status);

    [DllImport("advapi32.dll", EntryPoint = "StartServiceW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartService(ScHandle service, uint argumentCount, IntPtr arguments);
}
