using System.Security.Cryptography;

namespace DeviceConnect.Edge.WindowsService;

internal static class JournalKey
{
    private const int KeySize = 32;

    public static byte[] LoadOrCreate(string keyPath, string journalPath)
    {
        if (File.Exists(keyPath))
        {
            using var input = File.OpenRead(keyPath);
            if (input.Length is < 16 or > 4096)
                throw new CryptographicException("Journal key envelope is invalid.");
            byte[] envelope = new byte[(int)input.Length];
            input.ReadExactly(envelope);
            var key = ProtectedData.Unprotect(envelope, optionalEntropy: null, DataProtectionScope.CurrentUser);
            if (key.Length == KeySize)
                return key;

            CryptographicOperations.ZeroMemory(key);
            throw new CryptographicException("Journal key length is invalid.");
        }

        if (File.Exists(journalPath) || File.Exists(journalPath + "-wal") || File.Exists(journalPath + "-shm"))
            throw new CryptographicException("Existing evidence requires its original journal key.");

        var created = RandomNumberGenerator.GetBytes(KeySize);
        var temporary = keyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var encrypted = ProtectedData.Protect(created, optionalEntropy: null, DataProtectionScope.CurrentUser);
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(encrypted);
                output.Flush(flushToDisk: true);
            }
            File.Move(temporary, keyPath, overwrite: false);
            return created;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(created);
            throw;
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
