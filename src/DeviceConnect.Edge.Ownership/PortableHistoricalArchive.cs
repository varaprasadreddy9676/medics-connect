using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using Jose;

namespace DeviceConnect.Edge.Ownership;

public static class PortableHistoricalArchive
{
    internal const int MaxRecords = 32;
    internal const int MaxCiphertextChars = 8 * 1024 * 1024;
    private const string TransferType = "dc-recovery+jwe";
    private const string QuarantineType = "dc-quarantine+jwe";

    public static HistoricalExport Create(RecoveryPlan plan, Guid approvalId, Guid exportId,
        IReadOnlyList<HistoricalRecord> records, RSA receiver, X509Certificate2 signer, DateTimeOffset now)
    {
        if (!plan.IsValid(now) || approvalId == Guid.Empty || exportId == Guid.Empty ||
            records.Count is < 1 or > MaxRecords || receiver.KeySize < 2048 ||
            KeyFingerprint(receiver) != plan.RecipientPublicKeySha256)
            throw new OwnershipRefusedException("HISTORICAL_EXPORT_REFUSED");

        var itemValidation = ValidateRecords(plan, records);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(records, WireJson.Options);
        string ciphertext;
        try
        {
            ciphertext = Encrypt(plaintext, receiver, plan.RecipientKeyId, TransferType);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        if (ciphertext.Length > MaxCiphertextChars)
            throw new OwnershipRefusedException("HISTORICAL_EXPORT_SIZE");

        var manifest = new HistoricalExportManifest("2.0", exportId, plan.CaseId, approvalId, plan.Lane,
            plan.RecipientKeyId, plan.RecipientPublicKeySha256, now, plan.ExpiresAtUtc, CipherDigest(ciphertext),
            ciphertext.Length, itemValidation.Select(item => item.SignedEntry).ToArray());
        var bytes = JsonSerializer.SerializeToUtf8Bytes(manifest, WireJson.Options);
        var cms = new SignedCms(new ContentInfo(bytes), detached: true);
        var signing = new CmsSigner(signer)
        {
            IncludeOption = X509IncludeOption.EndCertOnly,
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1")
        };
        cms.ComputeSignature(signing, silent: true);
        return new(new SignedOwnershipDocument(bytes, cms.Encode()), ciphertext);
    }

    public static PreparedHistoricalImport PrepareImport(HistoricalExport input, RecoveryPlan plan, Guid approvalId,
        HistoricalExportKey source, RSA recipient, RSA quarantineKey, string quarantineKeyId, DateTimeOffset now)
    {
        if (input.SignedManifest.Content.Length is < 1 or > 24_576 ||
            input.SignedManifest.DetachedCms.Length is < 256 or > 32_768)
            throw new OwnershipRefusedException("HISTORICAL_MANIFEST_REFUSED");

        var snapshot = new SignedOwnershipDocument(input.SignedManifest.Content.ToArray(),
            input.SignedManifest.DetachedCms.ToArray());
        var verified = Validate(new HistoricalExport(snapshot, input.Ciphertext), plan, approvalId, source,
            recipient, quarantineKey, quarantineKeyId, now);
        return new PreparedHistoricalImport(verified.ExportId, verified.ManifestSha256, verified.ExpiresAtUtc,
            snapshot, quarantineKeyId, verified.QuarantineCiphertext, Array.AsReadOnly(verified.Records
                .Select(item => new PreparedHistoricalRecord(item.SignedEntry, item.CanonicalEnvelopeSha256)).ToArray()));
    }

    public static string KeyFingerprint(RSA recipient) =>
        WireJson.Sha256(recipient.ExportSubjectPublicKeyInfo());

    internal static ValidatedExport Validate(HistoricalExport input, RecoveryPlan plan, Guid approvalId,
        HistoricalExportKey source, RSA recipient, RSA quarantineKey, string quarantineKeyId, DateTimeOffset now)
    {
        if (!plan.IsValid(now) || source.Lane != plan.Lane || recipient.KeySize < 2048 || quarantineKey.KeySize < 2048 ||
            KeyFingerprint(recipient) != plan.RecipientPublicKeySha256 || KeyFingerprint(quarantineKey) ==
                plan.RecipientPublicKeySha256 ||
            !ValidKeyId(quarantineKeyId) || quarantineKeyId == plan.RecipientKeyId ||
            input.Ciphertext.Length is < 256 or > MaxCiphertextChars ||
            !input.Ciphertext.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-') ||
            input.SignedManifest.Content.Length is < 1 or > 24_576 ||
            input.SignedManifest.DetachedCms.Length is < 256 or > 32_768)
            throw new OwnershipRefusedException("HISTORICAL_SCOPE_OR_RECIPIENT_REFUSED");

        VerifyOriginalAssignment(source, plan.Lane, now);
        var signed = new SignedOwnershipDocument(input.SignedManifest.Content.ToArray(), input.SignedManifest.DetachedCms.ToArray());
        var manifest = source.Authority.Verify<HistoricalExportManifest>(signed,
            OwnershipAuthorityRole.HistoricalExport, now, maxBodyBytes: 24_576);
        if (manifest.SchemaVersion != "2.0" || manifest.ExportId == Guid.Empty ||
            manifest.CaseId != plan.CaseId || manifest.ApprovalId != approvalId || manifest.Lane != plan.Lane ||
            manifest.RecipientKeyId != plan.RecipientKeyId ||
            manifest.RecipientPublicKeySha256 != plan.RecipientPublicKeySha256 ||
            manifest.CreatedAtUtc.Offset != TimeSpan.Zero || manifest.ExpiresAtUtc.Offset != TimeSpan.Zero ||
            manifest.CreatedAtUtc > now || manifest.CreatedAtUtc >= manifest.ExpiresAtUtc ||
            manifest.ExpiresAtUtc <= now || manifest.ExpiresAtUtc > plan.ExpiresAtUtc ||
            manifest.CiphertextLength != input.Ciphertext.Length || manifest.CiphertextSha256 != CipherDigest(input.Ciphertext) ||
            manifest.Records is not { Length: > 0 and <= MaxRecords })
            throw new OwnershipRefusedException("HISTORICAL_MANIFEST_REFUSED");

        byte[] plaintext;
        try
        {
            var headers = JWT.Headers(input.Ciphertext);
            if (headers.Count != 4 || !IsHeader("typ", TransferType) || !IsHeader("kid", plan.RecipientKeyId) ||
                !IsHeader("alg", "RSA-OAEP-256") || !IsHeader("enc", "A256GCM"))
                throw new OwnershipRefusedException("HISTORICAL_CIPHER_PROFILE_REFUSED");
            plaintext = JWT.DecryptBytes(input.Ciphertext, recipient, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM);

            bool IsHeader(string name, string expected) =>
                headers.TryGetValue(name, out var value) && value is string text && text == expected;
        }
        catch (Exception error) when (error is JoseException or CryptographicException or ArgumentException or JsonException)
        {
            throw new OwnershipRefusedException("HISTORICAL_CIPHERTEXT_INVALID");
        }

        try
        {
            var records = JsonSerializer.Deserialize<HistoricalRecord[]>(plaintext, WireJson.Options)
                ?? throw new OwnershipRefusedException("HISTORICAL_RECORD_INVALID");
            var validated = ValidateRecords(plan, records);
            if (!validated.Select(item => item.SignedEntry).SequenceEqual(manifest.Records))
                throw new OwnershipRefusedException("HISTORICAL_RECORD_MANIFEST_MISMATCH");

            var quarantine = Encrypt(plaintext, quarantineKey, quarantineKeyId, QuarantineType);
            if (quarantine.Length > MaxCiphertextChars)
                throw new OwnershipRefusedException("HISTORICAL_QUARANTINE_SIZE");
            return new ValidatedExport(manifest.ExportId, WireJson.Sha256(signed.Content),
                manifest.ExpiresAtUtc, quarantine, validated);
        }
        catch (JsonException)
        {
            throw new OwnershipRefusedException("HISTORICAL_RECORD_INVALID");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void VerifyOriginalAssignment(HistoricalExportKey source, HistoricalLane lane, DateTimeOffset now)
    {
        var originated = source.VerifiedAssignmentAtUtc;
        var original = source.OriginalAssignment;
        if (originated.Offset != TimeSpan.Zero || originated > now ||
            original.Content.Length is < 1 or > 16_384 || original.DetachedCms.Length is < 256 or > 32_768 ||
            source.Authority.SignerSha256 == source.OriginalAssignmentAuthority.SignerSha256)
            throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");

        var snapshot = new SignedOwnershipDocument(original.Content.ToArray(), original.DetachedCms.ToArray());
        if (WireJson.Sha256(snapshot.Content) != lane.OriginalSignedAssignmentSha256)
            throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");

        // The source registry supplies the authoritative original site for legacy synthetic V1 assignments.
        // V2 also signs the facility directly, so it must match both the historical case and the signed grant.
        if (HasOriginalAssignmentVersion(snapshot.Content))
        {
            var grant = source.OriginalAssignmentAuthority.Verify<OwnershipGrant>(snapshot, OwnershipAuthorityRole.Assignment,
                originated);
            if (!grant.IsValid() || grant.Scope.TenantId != lane.TenantId || grant.Scope.FacilityId != lane.FacilityId ||
                grant.Scope.GatewayId != lane.GatewayId || grant.Scope.DeviceId != lane.DeviceId ||
                grant.AssignmentId != lane.AssignmentId ||
                grant.Generation != lane.Generation || grant.ProfileLockSha256 != lane.ProfileLockSha256 ||
                originated < grant.ActivatesAtUtc || originated >= grant.ExpiresAtUtc)
                throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");
            return;
        }

        var legacy = source.OriginalAssignmentAuthority.Verify<LegacySyntheticAssignment>(snapshot,
            OwnershipAuthorityRole.Assignment, originated);
        if (!legacy.SyntheticOnly || legacy.TenantId != lane.TenantId || legacy.GatewayId != lane.GatewayId ||
            legacy.AssignmentId != lane.AssignmentId || legacy.DeviceId != lane.DeviceId || legacy.Generation != lane.Generation ||
            legacy.ProfileLockSha256 != lane.ProfileLockSha256 ||
            originated < legacy.NotBeforeUtc || originated >= legacy.ExpiresAtUtc)
            throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");
    }

    private static bool HasOriginalAssignmentVersion(byte[] content)
    {
        try
        {
            using var document = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 16 });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");
            return document.RootElement.TryGetProperty("schemaVersion", out _);
        }
        catch (JsonException)
        {
            throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ASSIGNMENT_REFUSED");
        }
    }

    internal static bool ValidKeyId(string? value) =>
        value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    private static string CipherDigest(string ciphertext) => WireJson.Sha256(Encoding.ASCII.GetBytes(ciphertext));

    private static string Encrypt(byte[] plaintext, RSA key, string keyId, string type) =>
        JWT.EncodeBytes(plaintext, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM,
            extraHeaders: new Dictionary<string, object> { ["typ"] = type, ["kid"] = keyId });

    private static IReadOnlyList<ValidatedRecord> ValidateRecords(RecoveryPlan plan, IReadOnlyList<HistoricalRecord> records)
    {
        if (records.Count is < 1 or > MaxRecords)
            throw new OwnershipRefusedException("HISTORICAL_RECORD_COUNT_REFUSED");

        var validated = new List<ValidatedRecord>(records.Count);
        var seenIds = new HashSet<Guid>();
        var seenSequences = new HashSet<long>();
        foreach (var record in records)
        {
            if (record is not { OriginalEnvelopeBytes.Length: > 0 and <= WireJson.MaxEnvelopeBytes } ||
                record.PriorReceiptId == Guid.Empty)
                throw new OwnershipRefusedException("HISTORICAL_RECORD_INVALID");

            RawEnvelope envelope;
            try
            {
                envelope = JsonSerializer.Deserialize<RawEnvelope>(record.OriginalEnvelopeBytes, WireJson.Options)
                    ?? throw new OwnershipRefusedException("HISTORICAL_RECORD_INVALID");
                CryptographicOperations.ZeroMemory(envelope.DecodePayload());
            }
            catch (Exception error) when (error is JsonException or WireException)
            {
                throw new OwnershipRefusedException("HISTORICAL_RECORD_INVALID");
            }

            long sequence = long.Parse(envelope.Sequence, System.Globalization.CultureInfo.InvariantCulture);
            long generation = long.Parse(envelope.Generation, System.Globalization.CultureInfo.InvariantCulture);
            var raw = Guid.Parse(envelope.RawId);
            if (envelope.AssignmentId != plan.Lane.AssignmentId.ToString("D") || generation != plan.Lane.Generation ||
                envelope.GatewayId != plan.Lane.GatewayId.ToString("D") || envelope.DeviceId != plan.Lane.DeviceId.ToString("D") ||
                envelope.ProfileLockSha256 != plan.Lane.ProfileLockSha256 ||
                sequence < plan.FirstSequence || sequence > plan.LastSequence ||
                !seenIds.Add(raw) || !seenSequences.Add(sequence))
                throw new OwnershipRefusedException("HISTORICAL_RECORD_SCOPE_REFUSED");

            var entry = new HistoricalExportEntry(raw, sequence, WireJson.Sha256(record.OriginalEnvelopeBytes),
                envelope.PayloadSha256, record.PriorReceiptId);
            var canonical = JsonSerializer.SerializeToUtf8Bytes(envelope, WireJson.Options);
            validated.Add(new ValidatedRecord(entry, WireJson.Sha256(canonical)));
            CryptographicOperations.ZeroMemory(canonical);
        }
        return validated;
    }

    private sealed record LegacySyntheticAssignment(bool SyntheticOnly, Guid TenantId, Guid GatewayId,
        Guid AssignmentId, long Generation, Guid DeviceId, string ProfileLockSha256, DateTimeOffset NotBeforeUtc,
        DateTimeOffset ExpiresAtUtc, Uri CloudOrigin, string GatewayCertificateSha256, int? TcpPort = null,
        JsonElement? Serial = null);

    internal sealed record ValidatedRecord(HistoricalExportEntry SignedEntry, string CanonicalEnvelopeSha256);
    internal sealed record ValidatedExport(Guid ExportId, string ManifestSha256, DateTimeOffset ExpiresAtUtc,
        string QuarantineCiphertext, IReadOnlyList<ValidatedRecord> Records);
}

public sealed record PreparedHistoricalRecord(HistoricalExportEntry Entry, string CanonicalEnvelopeSha256);

public sealed class PreparedHistoricalImport
{
    internal PreparedHistoricalImport(Guid exportId, string manifestSha256, DateTimeOffset expiresAtUtc,
        SignedOwnershipDocument originalManifest, string quarantineKeyId, string quarantineCiphertext,
        IReadOnlyList<PreparedHistoricalRecord> records)
    {
        ExportId = exportId;
        ManifestSha256 = manifestSha256;
        ExpiresAtUtc = expiresAtUtc;
        OriginalManifest = originalManifest;
        QuarantineKeyId = quarantineKeyId;
        QuarantineCiphertext = quarantineCiphertext;
        Records = records;
    }

    public Guid ExportId { get; }
    public string ManifestSha256 { get; }
    public DateTimeOffset ExpiresAtUtc { get; }
    public SignedOwnershipDocument OriginalManifest { get; }
    public string QuarantineKeyId { get; }
    public string QuarantineCiphertext { get; }
    public IReadOnlyList<PreparedHistoricalRecord> Records { get; }
}
