using Microsoft.Data.Sqlite;

namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox
{
    public static void BackupSnapshot(string sourcePath, string destinationPath, RelayRouteBinding binding,
        byte[] protectedKey)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (!binding.IsValid() || protectedKey is not { Length: 32 })
            throw new ArgumentException("An exact relay binding and protected key are required.");
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Relay backups require a protected Unix directory.");

        var destination = Path.GetFullPath(destinationPath);
        foreach (var suffix in new[] { "", "-journal", "-wal", "-shm" })
        {
            var candidate = new FileInfo(destination + suffix);
            if (candidate.Exists || candidate.LinkTarget is not null || Directory.Exists(candidate.FullName))
                throw new IOException("The relay backup destination already exists.");
        }

        using var source = OpenReadOnlyJournal(sourcePath);
        VerifyJournalScope(source, null, binding, protectedKey);
        var staged = Path.Combine(Path.GetDirectoryName(destination)!, $".dc-relay-{Guid.NewGuid():N}.tmp");
        using (new FileStream(staged, new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        }))
        {
        }

        try
        {
            using (var backup = new SqliteConnection(JournalConnection(staged, SqliteOpenMode.ReadWrite)))
            {
                backup.Open();
                source.BackupDatabase(backup);
                using var journalMode = Command(backup, null, "PRAGMA journal_mode=DELETE");
                if (!string.Equals(journalMode.ExecuteScalar() as string, "delete", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("The relay backup did not produce a standalone SQLite file.");
                VerifyJournalScope(backup, null, binding, protectedKey);

                using var verify = Command(backup, null, "PRAGMA quick_check");
                using var results = verify.ExecuteReader();
                if (!results.Read() || results.GetString(0) != "ok" || results.Read())
                    throw new InvalidDataException("The relay backup failed its SQLite integrity check.");
            }

            using (var file = new FileStream(staged, FileMode.Open, FileAccess.Write, FileShare.None))
                file.Flush(flushToDisk: true);
            File.Move(staged, destination, overwrite: false);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-journal", "-wal", "-shm" })
                File.Delete(staged + suffix);
        }
    }
}
