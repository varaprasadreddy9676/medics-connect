using System.ComponentModel;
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
            Console.Error.WriteLine("Expected snapshot, verify-pipe-denied, or verify-key-denied <wrapped fixture key>.");
            return 2;
    }
}
catch (RpcException exception)
{
    Console.Error.WriteLine($"Native status RPC failed: {exception.StatusCode}.");
    return 1;
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or Win32Exception)
{
    Console.Error.WriteLine($"Windows probe failed: {exception.GetType().Name}.");
    return 1;
}

static class NativeAclProbe
{
    public static void VerifyRestrictedClientDenied()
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
            }
        }
        finally
        {
            Marshal.FreeHGlobal(memory);
        }
    }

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
