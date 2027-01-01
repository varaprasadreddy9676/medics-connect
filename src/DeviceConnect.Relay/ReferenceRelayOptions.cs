using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;

namespace DeviceConnect.Relay;

internal sealed record ReferenceRelayOptions(string SchemaVersion, bool SyntheticOnly, RelayRouteBinding Binding,
    Uri CloudOrigin, string CloudCertificateSha256, Uri TargetEndpoint, string TargetAddress, string TargetServerSha256,
    string TargetCertificateSha256, string GrantExpiresAtUtc, string StateDirectory,
    string? TargetReceiptSignerSha256 = null)
{
    internal const string TargetPath = "/api/v2/reference-relay/transport";

    internal bool IsValid(DateTimeOffset now, bool requireActiveGrant = true) =>
        SchemaVersion == "2.0" && SyntheticOnly && Binding is { TenantId: var tenant, FacilityId: var site,
            RelayId: var relay, RouteId: var route, DestinationId: var destination, Version: > 0 } &&
        tenant != Guid.Empty && site != Guid.Empty && relay != Guid.Empty && route != Guid.Empty && destination != Guid.Empty &&
        SafeHttps(CloudOrigin) && CloudOrigin.AbsolutePath == "/" && SafeHttps(TargetEndpoint) &&
        TargetEndpoint.AbsolutePath == TargetPath && IPAddress.TryParse(TargetAddress, out var address) &&
        address.ToString() == TargetAddress && IsPrivateIpv4(address) &&
        (!IPAddress.TryParse(TargetEndpoint.IdnHost, out var targetHost) || targetHost.Equals(address)) &&
        WireJson.IsDigest(CloudCertificateSha256) && WireJson.IsDigest(TargetServerSha256) &&
        WireJson.IsDigest(TargetCertificateSha256) && CloudCertificateSha256 != TargetCertificateSha256 &&
        (TargetReceiptSignerSha256 is null || (WireJson.IsDigest(TargetReceiptSignerSha256) &&
            TargetReceiptSignerSha256 != TargetCertificateSha256 && TargetReceiptSignerSha256 != CloudCertificateSha256 &&
            TargetReceiptSignerSha256 != TargetServerSha256)) &&
        WireJson.IsUtc(GrantExpiresAtUtc) && (!requireActiveGrant || ExpiresAt > now) && ExpiresAt - now <= TimeSpan.FromDays(7) &&
        StateDirectory is { Length: >= 2 and <= 512 } && Path.IsPathFullyQualified(StateDirectory);

    internal DateTimeOffset ExpiresAt => DateTimeOffset.ParseExact(GrantExpiresAtUtc, WireJson.UtcFormat,
        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal);

    private static bool SafeHttps(Uri? uri) => uri is { IsAbsoluteUri: true, Scheme: "https" } &&
        uri.UserInfo.Length == 0 && uri.Fragment.Length == 0 && uri.Query.Length == 0 &&
        uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4;

    private static bool IsPrivateIpv4(IPAddress address)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return false;
        var parts = address.GetAddressBytes();
        if (parts[3] is 0 or 255)
            return false;
        return parts[0] is 10 or 127 || (parts[0] == 172 && parts[1] is >= 16 and <= 31) ||
            (parts[0] == 192 && parts[1] == 168);
    }
}

internal static class ProtectedRelayFiles
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    internal static ReferenceRelayOptions Load(string folder, DateTimeOffset now, bool requireActiveGrant = true)
    {
        RequirePrivateDirectory(folder);
        var bytes = Read(folder, "relay.json", 8192);
        var options = JsonSerializer.Deserialize<ReferenceRelayOptions>(bytes, WireJson.Options);
        if (options?.IsValid(now, requireActiveGrant) != true)
            throw new InvalidDataException("The reference relay configuration is invalid.");
        RequirePrivateDirectory(options.StateDirectory);
        if (Path.GetFullPath(folder) == Path.GetFullPath(options.StateDirectory))
            throw new InvalidDataException("The protected configuration and writable state need distinct directories.");
        return options;
    }

    internal static void RequirePrivateDirectory(string folder)
    {
        if (!Path.IsPathFullyQualified(folder) || folder != Path.GetFullPath(folder) || OperatingSystem.IsWindows())
            throw new InvalidDataException("The reference relay requires an exact private Unix directory.");

        for (var current = new DirectoryInfo(folder); current is not null; current = current.Parent)
        {
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("The reference relay configuration path is unavailable.");
        }

        if ((File.GetUnixFileMode(folder) & ~PrivateDirectory) != 0)
            throw new UnauthorizedAccessException("The reference relay directory is not private.");
    }

    internal static void CheckStateFiles(string folder)
    {
        foreach (var name in new[] { "relay.sqlite", "relay.sqlite-wal", "relay.sqlite-shm", "relay.lock" })
        {
            var path = Path.Combine(folder, name);
            var info = new FileInfo(path);
            if (info.LinkTarget is not null || (info.Exists && !ProtectedFile(info)))
                throw new UnauthorizedAccessException("The relay state file is not protected.");
        }
    }

    internal static byte[] Read(string folder, string name, int maximum)
    {
        var path = Path.Combine(folder, name);
        var info = new FileInfo(path);
        if (!info.Exists || !ProtectedFile(info))
            throw new UnauthorizedAccessException("The relay configuration file is not protected.");
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 || file.Length > maximum)
            throw new InvalidDataException("The relay configuration file exceeds its size bound.");
        var bytes = new byte[file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    internal static void BackupJournal(string configuration, ReferenceRelayOptions options, byte[] key, string destination)
    {
        if (!Path.IsPathFullyQualified(destination) || destination != Path.GetFullPath(destination) ||
            Path.GetExtension(destination) != ".sqlite")
            throw new ArgumentException("Choose a new absolute relay backup SQLite path.");

        var backupDirectory = Path.GetDirectoryName(destination)!;
        RequirePrivateDirectory(backupDirectory);
        foreach (var protectedDirectory in new[] { configuration, options.StateDirectory })
        {
            if (backupDirectory == protectedDirectory ||
                backupDirectory.StartsWith(protectedDirectory + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
                protectedDirectory.StartsWith(backupDirectory + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                throw new ArgumentException("The relay backup requires a separate protected directory.");
        }

        using var instance = new FileStream(Path.Combine(options.StateDirectory, "relay.lock"),
            FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        RelayInbox.BackupSnapshot(Path.Combine(options.StateDirectory, "relay.sqlite"), destination, options.Binding, key);
    }

    internal static byte[] ReadInboxKey(string folder)
    {
        var key = Read(folder, "inbox.key", 32);
        if (key.Length == 32)
            return key;
        CryptographicOperations.ZeroMemory(key);
        throw new InvalidDataException("The relay journal key must be exactly 32 bytes.");
    }

    internal static X509Certificate2 Certificate(string folder, string name) =>
        X509CertificateLoader.LoadCertificate(Read(folder, name, 8192));

    internal static X509Certificate2 ClientCertificate(string folder, string prefix, string expected)
    {
        var pfx = Read(folder, prefix + "-client.pfx", 65_536);
        byte[]? secret = null;
        try
        {
            secret = Read(folder, prefix + "-client.password", 256);
            var password = new UTF8Encoding(false, true).GetString(secret).TrimEnd('\r', '\n');
            if (password.Length == 0 || password.Any(char.IsControl))
                throw new InvalidDataException("The relay identity password is invalid.");
            var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
            var identity = X509CertificateLoader.LoadPkcs12(pfx, password, flags);
            if (!identity.HasPrivateKey || WireJson.Sha256(identity.RawData) != expected)
            {
                identity.Dispose();
                throw new CryptographicException("The relay client certificate does not match the configured identity.");
            }
            return identity;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
            if (secret is not null)
                CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static bool ProtectedFile(FileInfo info) => !OperatingSystem.IsWindows() &&
        (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) == 0 &&
        (File.GetUnixFileMode(info.FullName) & ~PrivateFile) == 0;
}
