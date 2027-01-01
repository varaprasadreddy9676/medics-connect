using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;
using Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes;
using Microsoft.Win32.SafeHandles;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsStatusPipe(
    SecurityIdentifier service, SecurityIdentifier readers, SecurityIdentifier? operators)
{
    // Client rights intentionally omit FILE_CREATE_PIPE_INSTANCE (FILE_APPEND_DATA).
    private readonly string security = $"O:{service}D:P(A;;GA;;;SY)(A;;GA;;;{service})" +
        $"(A;;0x{(int)StatusPipeClient.ClientRights:X};;;BA)(A;;0x{(int)StatusPipeClient.ClientRights:X};;;{readers})" +
        (operators is null ? "" : $"(A;;0x{(int)StatusPipeClient.ClientRights:X};;;{operators})");

    public NamedPipeServerStream Create(CreateNamedPipeServerStreamContext context)
    {
        if (context.NamedPipeEndPoint.PipeName != StatusPipeClient.PipeName)
            throw new InvalidOperationException("Unrecognized local status endpoint.");
        const uint transportFlags = 0xC0080000; // Overlapped, write-through, first pipe instance.
        return CreateLocal(context.NamedPipeEndPoint.PipeName, security, unchecked((uint)context.PipeOptions) & transportFlags, 64);
    }

    internal static NamedPipeServerStream CreateLocal(string pipeName, string security, uint flags, uint maxInstances)
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(security, 1, out var descriptor, out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());

        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = descriptor
            };
            const uint duplex = 3;
            const uint rejectRemoteClients = 0x8;
            var handle = CreateNamedPipe(@"\\.\pipe\" + pipeName, duplex | flags,
                rejectRemoteClients, maxInstances, 4096, 4096, 0, ref attributes);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode,
        uint maxInstances, uint outputBuffer, uint inputBuffer, uint defaultTimeout, ref SecurityAttributes attributes);

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string descriptor, uint revision, out IntPtr converted, out uint size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr allocation);
}
