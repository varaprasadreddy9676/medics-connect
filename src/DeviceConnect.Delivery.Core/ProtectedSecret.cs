namespace DeviceConnect.Delivery.Core;

public static class ProtectedSecret
{
    public static byte[] Read(string path, int maxBytes)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) || (!OperatingSystem.IsWindows() &&
            (File.GetUnixFileMode(path) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0))
        {
            throw new UnauthorizedAccessException("Secret file ACL exceeds the synthetic deployment policy.");
        }

        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length <= 0 || file.Length > maxBytes)
        {
            throw new InvalidDataException("Secret file size is invalid.");
        }

        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }
}
