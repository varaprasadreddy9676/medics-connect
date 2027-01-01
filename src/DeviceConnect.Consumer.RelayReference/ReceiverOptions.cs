using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Consumer.RelayReference;

internal sealed record ReceiverOptions(string SchemaVersion, bool SyntheticOnly, Guid TenantId, Guid FacilityId, Guid RelayId,
    Guid RouteId, Guid DestinationId, string GrantEpoch, Guid EventId, Guid ResultId, string RepresentationSha256,
    string RelayCertificateSha256, string OperatorCertificateSha256, string TargetSignerSha256, string RelayCloudKeySha256,
    string StateDirectory, string ListenAddress, int Port, string ExpiresAtUtc, Uri? WorkspaceOrigin = null,
    ReceiverCorrectionOptions? Correction = null)
{
    internal static ReceiverOptions Read(string directory)
    {
        var settings = JsonSerializer.Deserialize<ReceiverOptions>(PrivateFiles.Read(directory, "receiver.json", 8192), WireJson.Options);
        if (settings is not { SchemaVersion: "2.0", SyntheticOnly: true, Port: >= 1024 and <= 65535 } ||
            settings.TenantId == Guid.Empty || settings.FacilityId == Guid.Empty || settings.RelayId == Guid.Empty ||
            settings.RouteId == Guid.Empty || settings.DestinationId == Guid.Empty || settings.EventId == Guid.Empty ||
            settings.ResultId == Guid.Empty || !WireJson.IsLaneInteger(settings.GrantEpoch) ||
            !WireJson.IsDigest(settings.RepresentationSha256) || !WireJson.IsDigest(settings.RelayCloudKeySha256) ||
            !WireJson.IsDigest(settings.RelayCertificateSha256) || !WireJson.IsDigest(settings.OperatorCertificateSha256) ||
            !WireJson.IsDigest(settings.TargetSignerSha256) || settings.RelayCertificateSha256 == settings.OperatorCertificateSha256 ||
            settings.TargetSignerSha256 == settings.RelayCertificateSha256 || settings.TargetSignerSha256 == settings.OperatorCertificateSha256 ||
            (settings.Correction is { } correction &&
                (correction.EventId == Guid.Empty || correction.EventId == settings.EventId || !WireJson.IsDigest(correction.RepresentationSha256))) ||
            (!ValidWorkspace(settings.WorkspaceOrigin, settings.Port)) || !PrivateFiles.IsSyntheticAddress(settings.ListenAddress) || !WireJson.IsUtc(settings.ExpiresAtUtc) ||
            settings.ExpiresAt <= DateTimeOffset.UtcNow || settings.ExpiresAt - DateTimeOffset.UtcNow > TimeSpan.FromDays(2))
            throw new InvalidDataException("Invalid synthetic target fixture configuration.");

        PrivateFiles.VerifyDirectory(settings.StateDirectory);
        return settings;
    }

    internal ReceiverEventSlot? Slot(Guid eventId) => eventId == EventId
        ? new ReceiverEventSlot(EventId, 1, RepresentationSha256, false)
        : Correction is { } correction && eventId == correction.EventId
            ? new ReceiverEventSlot(correction.EventId, 2, correction.RepresentationSha256, true)
            : null;

    private static bool ValidWorkspace(Uri? value, int port) => value is null ||
        (value.IsAbsoluteUri && value.Scheme == Uri.UriSchemeHttps && value.HostNameType == UriHostNameType.Dns &&
         value.Port == port && value.AbsolutePath == "/" && value.UserInfo.Length == 0 &&
         value.Query.Length == 0 && value.Fragment.Length == 0);

    internal DateTimeOffset ExpiresAt => DateTimeOffset.ParseExact(ExpiresAtUtc, WireJson.UtcFormat,
        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal);
}

internal sealed record ReceiverCorrectionOptions(Guid EventId, string RepresentationSha256);
internal sealed record ReceiverEventSlot(Guid EventId, int Revision, string RepresentationSha256, bool IsCorrection);

internal static class PrivateFiles
{
    internal const UnixFileMode ReadWrite = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    internal static bool IsSyntheticAddress(string? address)
    {
        if (!IPAddress.TryParse(address, out var parsed) || parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            parsed.ToString() != address)
            return false;
        var bytes = parsed.GetAddressBytes();
        return bytes[0] is 10 or 127 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
            (bytes[0] == 192 && bytes[1] == 168);
    }

    internal static void VerifyDirectory(string path)
    {
        if (OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || Path.GetFullPath(path) != path)
            throw new InvalidDataException("A canonical protected directory is required.");
        for (var dir = new DirectoryInfo(path); dir is not null; dir = dir.Parent)
            if (!dir.Exists || dir.LinkTarget is not null)
                throw new InvalidDataException("Untrusted directory path.");
        if ((File.GetUnixFileMode(path) & ~(ReadWrite | UnixFileMode.UserExecute)) != 0)
            throw new UnauthorizedAccessException("The configuration directory is not private.");
    }

    internal static byte[] Read(string directory, string filename, int limit)
    {
        VerifyDirectory(directory);
        var path = Path.Combine(directory, filename);
        CheckFile(path, required: true);
        using var input = File.OpenRead(path);
        if (input.Length is < 1 || input.Length > limit)
            throw new InvalidDataException("The fixture input size is invalid.");
        var bytes = new byte[input.Length];
        input.ReadExactly(bytes);
        return bytes;
    }

    internal static void CheckFile(string path, bool required)
    {
        var item = new FileInfo(path);
        if (OperatingSystem.IsWindows() || item.LinkTarget is not null || (required && !item.Exists) ||
            (item.Exists && ((item.Attributes & FileAttributes.Directory) != 0 || (File.GetUnixFileMode(path) & ~ReadWrite) != 0)))
            throw new UnauthorizedAccessException("The fixture requires a protected regular file.");
    }

    internal static X509Certificate2 LoadKey(string directory, string name)
    {
        var bytes = Read(directory, name + ".pfx", 65536);
        var password = Read(directory, name + ".password", 256);
        try
        {
            var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
            return X509CertificateLoader.LoadPkcs12(bytes, System.Text.Encoding.UTF8.GetString(password).TrimEnd('\r', '\n'), flags);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(password);
        }
    }
}
