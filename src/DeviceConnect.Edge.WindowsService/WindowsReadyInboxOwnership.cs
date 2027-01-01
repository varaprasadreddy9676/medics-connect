using System.Runtime.InteropServices;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Core.Transport;
using DeviceConnect.Edge.Ownership;
using Microsoft.Win32.SafeHandles;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsReadyInboxOwnership(string directory, SafeFileHandle handle, string fingerprint)
    : IPhysicalOwnershipSession
{
    private readonly Guid sessionId = Guid.NewGuid();

    internal string DirectoryPath => directory;

    internal static WindowsReadyInboxOwnership Open(ReadyFileSettings settings, string fingerprint)
    {
        var directory = InstallerStorage.VerifyReadyInboxDirectory(settings.InboxId);
        const uint readAttributes = 0x80;
        const uint shareReadAndWrite = 3;
        const uint openExisting = 3;
        const uint directoryWithoutReparse = 0x02200000;
        var pinned = OpenDirectory(directory, readAttributes, shareReadAndWrite, IntPtr.Zero, openExisting,
            directoryWithoutReparse, IntPtr.Zero);
        var session = new WindowsReadyInboxOwnership(directory, pinned, fingerprint);
        if (session.Observe() is not { Connected: true })
        {
            session.Dispose();
            throw new OwnershipRefusedException("READY_FILE_DIRECTORY_UNVERIFIED");
        }

        return session;
    }

    public PhysicalObservation Observe() => new(sessionId, fingerprint, PhysicalAssurance.SyntheticExclusive,
        !handle.IsClosed && !handle.IsInvalid && GetFileInformationByHandleEx(handle, 9, out var attributes, 8) &&
        ((FileAttributes)attributes.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory);

    public void Dispose() => handle.Dispose();

    internal static async Task RunAsync(ReferenceReadyFileSession session, Guid? selected, Func<bool> permitted,
        Action<string> report, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested && permitted())
        {
            IEnumerable<Guid?> candidates = selected is { } file ? [file] : session.EnumerateCandidates();
            var processed = 0;
            foreach (var candidate in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (candidate is { } id)
                {
                    if (!permitted())
                        return;
                    var result = await session.ReceiveAsync(id, cancellationToken);
                    report(result.IssueCode ?? "");
                }
                if (++processed % 8 == 0)
                    await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken);
            }
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo
    {
        public uint Attributes;
        public uint Tag;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle OpenDirectory(string fileName, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, out AttributeTagInfo info, uint infoSize);
}
