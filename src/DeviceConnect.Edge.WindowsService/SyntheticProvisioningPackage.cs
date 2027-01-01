using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Workstation;

internal sealed class SyntheticProvisioningPackage
{
    private readonly byte[] original;

    private SyntheticProvisioningPackage(byte[] original, Assignment assignment)
    {
        this.original = original;
        Assignment = assignment;
        Fingerprint = Convert.ToHexStringLower(SHA256.HashData(original));
    }

    public Assignment Assignment { get; }
    public string Fingerprint { get; }

    public static SyntheticProvisioningPackage Read(string path)
    {
        var bytes = ReadBounded(path, 114_688);
        var authority = ReadBounded(LocalMaintenanceContract.AssignmentAuthority, 8192);
        using var input = new MemoryStream(bytes, writable: false);
        using var zip = new ZipArchive(input, ZipArchiveMode.Read);
        if (zip.Entries.Count != 3)
            throw new InvalidDataException("The package must contain exactly three signed assignment files.");

        var assignment = DeviceConnect.Edge.Core.Assignment.Read(authority, Entry("assignment.json", 16_384),
            Entry("assignment.p7s", 16_384), Entry("profile-lock.json", 65_536));
        if ((!assignment.CloudOrigin.IsLoopback && !assignment.HasPinnedSiteCloud) || assignment.TcpPort is null)
            throw new InvalidDataException("Graphical first-run requires a synthetic TCP profile with an approved cloud binding.");

        return new(bytes, assignment);

        byte[] Entry(string name, int maxBytes)
        {
            var matches = zip.Entries.Where(entry => entry.FullName.Equals(name, StringComparison.Ordinal)).ToArray();
            if (matches.Length != 1 || matches[0].Length is < 1 || matches[0].Length > maxBytes)
                throw new InvalidDataException("The package contains an invalid required file.");
            using var entry = matches[0].Open();
            var payload = new byte[(int)matches[0].Length];
            entry.ReadExactly(payload);
            if (entry.ReadByte() != -1)
                throw new InvalidDataException("The package entry exceeds its declared length.");
            return payload;
        }
    }

    internal static string? PendingFingerprint(string? pendingPath = null)
    {
        var path = pendingPath ?? LocalMaintenanceContract.PendingAssignment;
        return File.Exists(path) ? Convert.ToHexStringLower(SHA256.HashData(ReadBounded(path, 114_688))) : null;
    }

    public void SaveAtomically(string destination, bool overwrite, Action<string>? protect = null)
    {
        var temp = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(original);
                output.Flush(flushToDisk: true);
            }

            protect?.Invoke(temp);
            File.Move(temp, destination, overwrite);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    private static byte[] ReadBounded(string path, int limit)
    {
        const uint genericRead = 0x80000000;
        const uint shareRead = 1;
        const uint openExisting = 3;
        const uint openReparsePoint = 0x00200000;
        using var handle = OpenFile(path, genericRead, shareRead, IntPtr.Zero, openExisting, openReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
            throw new IOException("A provisioning file cannot be opened.", new Win32Exception(Marshal.GetLastPInvokeError()));
        if ((File.GetAttributes(handle) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new InvalidDataException("A provisioning path is not a regular file.");

        using var source = new FileStream(handle, FileAccess.Read);
        if (source.Length is < 1 || source.Length > limit)
            throw new InvalidDataException("The provisioning file exceeds its size limit.");
        var result = new byte[(int)source.Length];
        source.ReadExactly(result);
        if (source.ReadByte() != -1)
            throw new InvalidDataException("The provisioning file changed while it was read.");
        return result;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
}
