using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;
using Microsoft.Win32.SafeHandles;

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
    private const string RestoreHold = "restore.pending";
    private const string RestoreApproval = "restore-approved.json";

    private sealed record RestoreApprovalRecord(string SchemaVersion, RelayRouteBinding Binding,
        string Cursor, string CaseId, string ApprovedAtUtc);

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
        foreach (var name in new[] { "relay.sqlite", "relay.sqlite-wal", "relay.sqlite-shm", "relay.lock", RestoreHold, RestoreApproval })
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
        RequireSeparateBackupPath(configuration, options.StateDirectory, destination);
        using var instance = OpenJournalLock(options.StateDirectory, FileMode.Open);
        RelayInbox.BackupSnapshot(Path.Combine(options.StateDirectory, "relay.sqlite"), destination, options.Binding, key);
    }

    internal static void StageRestoredJournal(string configuration, ReferenceRelayOptions options, byte[] key, string source)
    {
        RequireSeparateBackupPath(configuration, options.StateDirectory, source);
        RequirePrivateDirectory(options.StateDirectory);
        CheckStateFiles(options.StateDirectory);
        var sourceFile = new FileInfo(source);
        if (!sourceFile.Exists || !ProtectedFile(sourceFile) ||
            new[] { "-wal", "-shm", "-journal" }.Any(suffix => PathExists(source + suffix)))
            throw new InvalidDataException("The restore source must be a private standalone snapshot.");

        using var instance = OpenJournalLock(options.StateDirectory, FileMode.OpenOrCreate);
        var lockPath = Path.Combine(options.StateDirectory, "relay.lock");
        if (Directory.EnumerateFileSystemEntries(options.StateDirectory).Any(path => path != lockPath))
            throw new IOException("The restored relay journal requires a fresh state directory.");

        RelayInbox.InspectPending(source, options.Binding, key);
        using (var hold = OpenPrivateFile(Path.Combine(options.StateDirectory, RestoreHold), FileMode.CreateNew))
        {
            hold.Write("Reconcile the restored relay with cloud and receiving evidence before allowing delivery.\n"u8);
            hold.Flush(flushToDisk: true);
        }

        FlushRestoreDirectory(options.StateDirectory);
        RelayInbox.BackupSnapshot(source, Path.Combine(options.StateDirectory, "relay.sqlite"), options.Binding, key);
        FlushRestoreDirectory(options.StateDirectory);
    }

    internal static bool HasRestoreHold(string stateDirectory) => PathExists(Path.Combine(stateDirectory, RestoreHold));

    // The caller holds the journal lock across local inspection, cloud coverage and release.
    internal static void ReleaseRestoreHold(ReferenceRelayOptions options, RelayPendingInspection inspection,
        RelayRecoveryCoverageV2 coverage, string caseId, DateTimeOffset now)
    {
        if (caseId is not { Length: >= 1 and <= 64 } || !char.IsAsciiLetterOrDigit(caseId[0]) ||
            caseId.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '-')))
            throw new InvalidDataException("Supply the approved recovery case identifier.");

        var stateDirectory = options.StateDirectory;
        if (!HasRestoreHold(stateDirectory) || inspection is not { SchemaVersion: "2.0", Items.Length: 0, HasMore: false } ||
            inspection.Binding != options.Binding || coverage.SchemaVersion != "2.0" ||
            coverage.RouteId != options.Binding.RouteId || coverage.DestinationId != options.Binding.DestinationId ||
            coverage.AfterCursor != inspection.JournalCursor || coverage.FeedHeadCursor != inspection.JournalCursor ||
            coverage.HandoffHeadBeyondCursor != "0" || coverage.ApplicationHeadBeyondCursor != "0")
            throw new InvalidDataException("The restored journal still requires site reconciliation.");

        RequirePrivateDirectory(stateDirectory);
        CheckStateFiles(stateDirectory);
        var hold = Path.Combine(stateDirectory, RestoreHold);
        if (!File.Exists(hold))
            throw new InvalidDataException("The recovery hold is not a protected file.");

        var approvalPath = Path.Combine(stateDirectory, RestoreApproval);
        var approval = new RestoreApprovalRecord("2.0", options.Binding, inspection.JournalCursor, caseId, WireJson.Utc(now));
        if (PathExists(approvalPath))
        {
            var retained = JsonSerializer.Deserialize<RestoreApprovalRecord>(Read(stateDirectory, RestoreApproval, 4096),
                WireJson.Options);
            if (retained is null || !WireJson.IsUtc(retained.ApprovedAtUtc) ||
                retained != (approval with { ApprovedAtUtc = retained.ApprovedAtUtc }))
                throw new InvalidDataException("The retained restore approval does not match this recovery case.");
        }
        else
        {
            var temporary = Path.Combine(stateDirectory, $".restore-approval-{Guid.NewGuid():N}.tmp");
            var created = false;
            try
            {
                using (var record = OpenPrivateFile(temporary, FileMode.CreateNew))
                {
                    created = true;
                    JsonSerializer.Serialize(record, approval, WireJson.Options);
                    record.Flush(flushToDisk: true);
                }
                File.Move(temporary, approvalPath, overwrite: false);
            }
            finally
            {
                if (created)
                    File.Delete(temporary);
            }
        }

        FlushRestoreDirectory(stateDirectory);
        File.Delete(hold);
        FlushRestoreDirectory(stateDirectory);
    }

    internal static FileStream OpenJournalLock(string stateDirectory, FileMode mode) =>
        OpenPrivateFile(Path.Combine(stateDirectory, "relay.lock"), mode);

    private static FileStream OpenPrivateFile(string path, FileMode mode)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The reference relay requires private Unix files.");
        if (mode == FileMode.Open)
            return new FileStream(path, mode, FileAccess.ReadWrite, FileShare.None);
        return new FileStream(path, new FileStreamOptions
        {
            Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None, UnixCreateMode = PrivateFile
        });
    }

    private static void FlushRestoreDirectory(string directory)
    {
        // Persist the hold's directory entry before publishing the restored journal.
        var descriptor = OpenDirectoryDescriptor(directory, 0);
        if (descriptor < 0)
            throw new IOException("The restore hold directory could not be opened.");
        using var handle = new SafeFileHandle((IntPtr)descriptor, ownsHandle: true);
        if (FlushDirectoryDescriptor(handle) != 0)
            throw new IOException("The restore hold directory could not be made durable.");
    }

    [DllImport("libc", EntryPoint = "open", ExactSpelling = true)]
    private static extern int OpenDirectoryDescriptor([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", ExactSpelling = true)]
    private static extern int FlushDirectoryDescriptor(SafeFileHandle descriptor);

    private static bool PathExists(string path) =>
        File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null;

    private static void RequireSeparateBackupPath(string configuration, string stateDirectory, string path)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) ||
            Path.GetExtension(path) != ".sqlite")
            throw new ArgumentException("Choose an absolute relay backup SQLite path.");

        var backupDirectory = Path.GetDirectoryName(path)!;
        RequirePrivateDirectory(backupDirectory);
        foreach (var protectedDirectory in new[] { configuration, stateDirectory })
        {
            if (backupDirectory == protectedDirectory ||
                backupDirectory.StartsWith(protectedDirectory + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
                protectedDirectory.StartsWith(backupDirectory + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                throw new ArgumentException("The relay backup requires a separate protected directory.");
        }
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
