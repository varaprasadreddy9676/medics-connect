using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Win32.SafeHandles;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

[assembly: SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("Windows native execution is required to test SCM, DPAPI and named pipe ACLs.");
    return 1;
}

try
{
    switch (args)
    {
        case ["snapshot"]:
            using (var channel = StatusPipeClient.Connect())
            {
                var client = new StatusService.LocalStatusClient(channel);
                var status = await client.GetSnapshotAsync(new SnapshotRequest(),
                    deadline: DateTime.UtcNow.AddSeconds(5)).ResponseAsync;
                Console.WriteLine(JsonFormatter.Default.Format(status));
            }
            return 0;

        case ["verify-pipe-denied"]:
            NativeAclProbe.VerifyRestrictedClientDenied();
            return 0;

        case ["verify-enrollment-denied"]:
            NativeAclProbe.VerifyRestrictedEnrollmentDenied();
            return 0;

        case ["verify-control-denied"]:
            NativeAclProbe.VerifyRestrictedControlDenied();
            return 0;

        case ["verify-service-operator", var user, var sid, var role] when role is "operator" or "ordinary":
            ServiceOperatorProbe.Verify(user, sid, operatorExpected: role == "operator");
            return 0;

        case ["verify-key-denied", var probeKeyPath]:
            var wrapped = File.ReadAllBytes(probeKeyPath);
            try
            {
                var recovered = ProtectedData.Unprotect(wrapped, optionalEntropy: null, DataProtectionScope.CurrentUser);
                CryptographicOperations.ZeroMemory(recovered);
            }
            catch (CryptographicException)
            {
                Console.WriteLine("DPAPI refused the key under a different Windows user.");
                return 0;
            }
            Console.Error.WriteLine("DPAPI returned a service key to a different Windows user.");
            return 1;

        default:
            Console.Error.WriteLine("Expected snapshot, verify-pipe-denied, verify-enrollment-denied, verify-control-denied, verify-key-denied <wrapped fixture key>, or verify-service-operator <fixture-user> <SID> <operator|ordinary>.");
            return 2;
    }
}
catch (RpcException exception)
{
    Console.Error.WriteLine($"Native status RPC failed: {exception.StatusCode}.");
    return 1;
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException or ArgumentException)
{
    Console.Error.WriteLine($"Windows probe failed: {exception.GetType().Name}.");
    return 1;
}

static class NativeAclProbe
{
    public static void VerifyRestrictedClientDenied() => AsRestrictedClient(() =>
    {
        using var pipe = StatusPipeClient.OpenLocalPipe();
        try
        {
            pipe.Connect(3000);
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("The kernel denied the restricted client on the status named pipe.");
            return;
        }
        throw new InvalidOperationException("The restricted client connected to the status named pipe.");
    });

    public static void VerifyRestrictedEnrollmentDenied() => AsRestrictedClient(() =>
    {
        using var pipe = new NamedPipeClientStream(".", LocalMaintenanceContract.EnrollmentPipeName,
            StatusPipeClient.ClientRights, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous,
            HandleInheritability.None);
        try
        {
            pipe.Connect(3000);
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("The kernel denied the restricted client on the enrollment named pipe.");
            return;
        }
        throw new InvalidOperationException("The restricted client connected to the enrollment named pipe.");
    });

    public static void VerifyRestrictedControlDenied() => AsRestrictedClient(() =>
    {
        var manager = OpenSCManager(null, null, 0x1);
        if (manager == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            const uint startStop = 0x30;
            var service = OpenService(manager, StatusPipeClient.ServiceName, startStop);
            if (service != IntPtr.Zero)
            {
                CloseServiceHandle(service);
                throw new InvalidOperationException("The restricted actor obtained service start/stop access.");
            }

            const int accessDenied = 5;
            var failure = Marshal.GetLastPInvokeError();
            if (failure != accessDenied)
                throw new Win32Exception(failure);

            Console.WriteLine("Windows SCM denied the restricted actor start/stop rights.");
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    });

    private static void AsRestrictedClient(Action verify)
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);
        var administrator = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var sid = new byte[administrator.BinaryLength];
        administrator.GetBinaryForm(sid, 0);
        var memory = Marshal.AllocHGlobal(sid.Length);
        try
        {
            Marshal.Copy(sid, 0, memory, sid.Length);
            const uint disableMaxPrivilege = 1;
            if (!CreateRestrictedToken(identity.AccessToken, disableMaxPrivilege, 1,
                [new SidAndAttributes { Sid = memory }], 0, IntPtr.Zero, 0, IntPtr.Zero, out var restricted))
                throw new Win32Exception(Marshal.GetLastPInvokeError());

            using (restricted)
            {
                WindowsIdentity.RunImpersonated(restricted, () =>
                {
                    using var token = WindowsIdentity.GetCurrent();
                    if (new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator))
                        throw new InvalidOperationException("The test token retained the administrator grant.");
                    verify();
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(memory);
        }
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(SafeAccessTokenHandle token, uint flags,
        uint disableCount, [In] SidAndAttributes[] disable, uint deleteCount, IntPtr delete,
        uint restrictCount, IntPtr restrict, out SafeAccessTokenHandle restrictedToken);
}
