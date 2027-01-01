using System.Security.Cryptography;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Cloud.RecoveryApi;

internal sealed class RecoveryKeyMaterial : IDisposable
{
    private readonly RSA recipient = RSA.Create();
    private readonly RSA quarantine = RSA.Create();
    private readonly string recipientKeyId;
    private readonly string quarantineKeyId;
    private readonly object gate = new();

    internal RecoveryKeyMaterial(string recipientKeyId, string recipientPem, string quarantineKeyId, string quarantinePublicPem)
    {
        this.recipientKeyId = recipientKeyId;
        this.quarantineKeyId = quarantineKeyId;
        if (!ValidKeyId(recipientKeyId) || !ValidKeyId(quarantineKeyId) || recipientKeyId == quarantineKeyId)
            throw new InvalidOperationException("Recovery key roles require separate configured identifiers.");

        try
        {
            recipient.ImportFromPem(ReadPem(recipientPem, "PRIVATE KEY"));
            quarantine.ImportFromPem(ReadPem(quarantinePublicPem, "PUBLIC KEY"));
            if (recipient.KeySize < 2048 || quarantine.KeySize < 2048 ||
                PortableHistoricalArchive.KeyFingerprint(recipient) == PortableHistoricalArchive.KeyFingerprint(quarantine))
                throw new InvalidOperationException("Recovery key roles require separate eligible RSA keys.");
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal PreparedHistoricalImport Prepare(RecoveryPreflight preflight, HistoricalExport export)
    {
        if (preflight.Case.Plan.RecipientKeyId != recipientKeyId || preflight.Case.ApprovalId is not { } approval)
            throw new OwnershipRefusedException("RECOVERY_RECIPIENT_UNAVAILABLE");

        lock (gate)
        {
            return PortableHistoricalArchive.PrepareImport(export, preflight.Case.Plan, approval,
                preflight.Origin.Key, recipient, quarantine, quarantineKeyId, preflight.Now);
        }
    }

    public void Dispose()
    {
        recipient.Dispose();
        quarantine.Dispose();
    }

    private static string ReadPem(string path, string acceptedLabel)
    {
        using var file = File.OpenRead(path);
        if (file.Length is < 64 or > 32_768)
            throw new InvalidOperationException("Recovery key file has an invalid size.");

        var contents = new byte[(int)file.Length];
        file.ReadExactly(contents);
        try
        {
            if (file.ReadByte() != -1)
                throw new InvalidOperationException("Recovery key file changed while being read.");

            string text = System.Text.Encoding.ASCII.GetString(contents);
            if (!PemEncoding.TryFind(text, out var fields) || text[fields.Label] != acceptedLabel ||
                !string.IsNullOrWhiteSpace(text[..fields.Location.Start]) ||
                !string.IsNullOrWhiteSpace(text[fields.Location.End..]))
                throw new InvalidOperationException("Recovery key file has an invalid PEM role.");
            return text;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
        }
    }

    private static bool ValidKeyId(string key) => key.Length is > 0 and <= 64 &&
        key.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
}
