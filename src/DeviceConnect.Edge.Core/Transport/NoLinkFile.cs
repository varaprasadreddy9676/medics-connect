using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DeviceConnect.Edge.Core.Transport;

internal static class NoLinkFile
{
    public static FileStream OpenRead(string folder, string name)
    {
        if (Path.GetFileName(name) != name)
        {
            throw new UnauthorizedAccessException("File ingress accepts one carrier filename.");
        }

        if (OperatingSystem.IsWindows())
        {
            return OpenWindows(folder, name);
        }

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            return OpenUnix(folder, name);
        }

        throw new PlatformNotSupportedException("This host cannot safely open a ready artifact.");
    }

    private static FileStream OpenWindows(string folder, string name)
    {
        var volume = Path.GetPathRoot(folder)!;
        if (volume.StartsWith("\\\\", StringComparison.Ordinal) || new DriveInfo(volume).DriveType != DriveType.Fixed)
        {
            throw new UnauthorizedAccessException("The reference inbox requires a fixed local Windows volume.");
        }

        for (var directory = new DirectoryInfo(folder); directory is not null; directory = directory.Parent)
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException("Reparse points are refused in approved inbox folders.");
            }
        }

        const uint genericRead = 0x80000000;
        const uint shareRead = 0x00000001;
        const uint openExisting = 3;
        const uint noFollow = 0x00200000;
        const uint sequential = 0x08000000;
        const uint overlapped = 0x40000000;
        var handle = CreateFile(Path.Combine(folder, name), genericRead, shareRead, IntPtr.Zero, openExisting,
            noFollow | sequential | overlapped, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid)
            {
                throw OpenError(Marshal.GetLastWin32Error());
            }

            if (GetFileType(handle) != 1 || !GetFileInformationByHandle(handle, out var info) ||
                (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 || info.NumberOfLinks != 1)
            {
                throw new UnauthorizedAccessException("The selected input is not one regular local file.");
            }

            return new FileStream(handle, FileAccess.Read, 65_536, isAsync: true);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static FileStream OpenUnix(string folder, string name)
    {
        var mac = OperatingSystem.IsMacOS();
        var noFollowNonBlocking = mac ? 0x01000104 : 0x000A0800;
        var directoryFlags = noFollowNonBlocking | (mac ? 0x00100000 : 0x00010000);
        SafeFileHandle parent = OpenUnixHandle(UnixOpen("/", directoryFlags));
        try
        {
            foreach (var segment in folder.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                var nested = OpenUnixHandle(UnixOpenAt(parent, segment, directoryFlags));
                parent.Dispose();
                parent = nested;
            }

            var handle = OpenUnixHandle(UnixOpenAt(parent, name, noFollowNonBlocking));
            try
            {
                if (!(mac ? IsDarwinRegularFile(handle) : IsLinuxRegularFile(handle)))
                {
                    throw new UnauthorizedAccessException("The selected input is not one regular local file.");
                }

                // A Unix descriptor opened here is synchronous. FileStream still supports asynchronous reads over regular files.
                return new FileStream(handle, FileAccess.Read, 65_536, isAsync: false);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            parent.Dispose();
        }
    }

    private static SafeFileHandle OpenUnixHandle(int descriptor) => descriptor >= 0
        ? new SafeFileHandle((IntPtr)descriptor, ownsHandle: true)
        : throw OpenError(Marshal.GetLastWin32Error(), unix: true);

    private static IOException OpenError(int nativeError, bool unix = false)
    {
        if (nativeError == 2 || (!unix && nativeError == 3))
        {
            return new FileNotFoundException("The approved input has not appeared.");
        }

        return new IOException("The approved input could not be opened safely.");
    }

    private static bool IsLinuxRegularFile(SafeFileHandle handle)
    {
        const int emptyPath = 0x1000;
        const uint typeAndLinkCount = 0x0005;
        return LinuxStatx(handle, "", emptyPath, typeAndLinkCount, out var status) == 0 &&
            (status.Mask & typeAndLinkCount) == typeAndLinkCount && (status.Mode & 0xF000) == 0x8000 && status.Links == 1;
    }

    private static bool IsDarwinRegularFile(SafeFileHandle handle)
    {
        DarwinFileStatus status;
        var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? DarwinStat(handle, out status)
            : DarwinInode64Stat(handle, out status);
        return result == 0 && (status.Mode & 0xF000) == 0x8000 && status.Links == 1;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition,
        uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(SafeFileHandle file);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out WindowsFileInformation information);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int UnixOpen([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int UnixOpenAt(SafeFileHandle parent, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int LinuxStatx(SafeFileHandle descriptor, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        int flags, uint mask, out LinuxFileStatus status);

    [DllImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static extern int DarwinStat(SafeFileHandle descriptor, out DarwinFileStatus status);

    [DllImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static extern int DarwinInode64Stat(SafeFileHandle descriptor, out DarwinFileStatus status);

    [StructLayout(LayoutKind.Explicit, Size = 52)]
    private struct WindowsFileInformation
    {
        [FieldOffset(0)] public FileAttributes Attributes;
        [FieldOffset(40)] public uint NumberOfLinks;
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct LinuxFileStatus
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(16)] public uint Links;
        [FieldOffset(28)] public ushort Mode;
    }

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DarwinFileStatus
    {
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(6)] public ushort Links;
    }
}
