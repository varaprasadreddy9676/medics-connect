using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Ownership;

public sealed class ProcessHeldDeviceLock : IDisposable
{
    private readonly FileStream handle;

    private ProcessHeldDeviceLock(FileStream handle) => this.handle = handle;

    public static ProcessHeldDeviceLock Acquire(string protectedDirectory, string physicalFingerprint)
    {
        if (!WireJson.IsDigest(physicalFingerprint) || !Path.IsPathFullyQualified(protectedDirectory))
            throw new OwnershipRefusedException("LOCAL_LOCK_SCOPE_INVALID");

        var directory = new DirectoryInfo(protectedDirectory);
        if (!directory.Exists || directory.LinkTarget is not null)
            throw new OwnershipRefusedException("LOCAL_LOCK_PATH_UNSAFE");
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(protectedDirectory) &
            (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw new OwnershipRefusedException("LOCAL_LOCK_PATH_UNSAFE");

        var path = Path.Combine(protectedDirectory, physicalFingerprint + ".lock");
        if (new FileInfo(path).LinkTarget is not null)
            throw new OwnershipRefusedException("LOCAL_LOCK_PATH_UNSAFE");

        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.OpenOrCreate,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            return new ProcessHeldDeviceLock(new FileStream(path, options));
        }
        catch (IOException)
        {
            throw new OwnershipRefusedException("LOCAL_DEVICE_BUSY");
        }
        catch (UnauthorizedAccessException)
        {
            throw new OwnershipRefusedException("LOCAL_LOCK_PATH_UNSAFE");
        }
    }

    public void Dispose() => handle.Dispose();
}
