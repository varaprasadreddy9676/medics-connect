using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Jose;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DeviceConnect.Ownership.Tests;

public sealed class HistoricalCustodyTests
{
    [Fact]
    public void IndependentApprovalAndExplicitImporterScopeAreRequired()
    {
        using var fixture = new RecoveryFixture();
        fixture.Store.Request(fixture.Requester, fixture.Plan, fixture.Now);
        var unauthorized = fixture.Requester with { Capabilities = RecoveryCapability.IndependentlyApprove };
        Assert.Equal("RECOVERY_APPROVAL_REFUSED", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Store.Approve(unauthorized, fixture.Approval, fixture.Now)).Code);

        var archive = fixture.Export([fixture.Record(sequence: 1)]);
        Assert.Equal("RECOVERY_CASE_UNAVAILABLE", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(archive)).Code);
        fixture.Store.Approve(fixture.Approver, fixture.Approval, fixture.Now);
        fixture.Store.Approve(fixture.Approver, fixture.Approval, fixture.Now);

        var foreign = fixture.Importer with { FacilityId = Guid.NewGuid() };
        Assert.Equal("RECOVERY_CASE_UNAVAILABLE", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(archive, actor: foreign)).Code);
        Assert.Equal("RECOVERY_CASE_UNAVAILABLE", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(archive, actor: fixture.Importer with { SubjectId = Guid.NewGuid() })).Code);

        fixture.Store.Revoke(fixture.Approver, fixture.Plan.CaseId, expectedVersion: 2, fixture.Now);
        Assert.Equal("RECOVERY_CASE_UNAVAILABLE", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(archive)).Code);
        Assert.Equal(0, fixture.Count("historical_receipt"));
    }

    [Fact]
    public void ExactReplayReturnsSameReceiptsAndNewRecordsRemainEncryptedQuarantine()
    {
        using var fixture = new RecoveryFixture();
        fixture.Approve();
        var knownReceipt = Guid.NewGuid();
        var known = fixture.Record(sequence: 1) with { PriorReceiptId = knownReceipt };
        var fresh = fixture.Record(sequence: 2);
        var archive = fixture.Export([known, fresh]);
        var source = JsonSerializer.Deserialize<RawEnvelope>(known.OriginalEnvelopeBytes, WireJson.Options)!;
        var prior = new PriorIngressEvidence(fixture.Plan.Lane, 1, WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(
            source, WireJson.Options)), knownReceipt);
        PriorIngressEvidence? Lookup(HistoricalLane scope, Guid id)
        {
            Assert.Equal(fixture.Plan.Lane, scope);
            return id == Guid.Parse(source.RawId) ? prior : null;
        }

        var first = fixture.Import(archive, original: Lookup);
        var retry = fixture.Import(archive, original: (_, _) => throw new InvalidOperationException("Exact replay is stable."));
        Assert.Equal(first.ToArray(), retry.ToArray());
        Assert.Collection(first, reconciled =>
        {
            Assert.Equal("RECONCILED_EXISTING", reconciled.Status);
            Assert.Equal(knownReceipt, reconciled.PriorReceiptId);
        }, quarantined =>
        {
            Assert.Equal("QUARANTINED", quarantined.Status);
            Assert.Null(quarantined.PriorReceiptId);
            Assert.Equal(2, quarantined.OriginalSequence);
        });
        Assert.Equal(1, fixture.Count("recovery_export"));
        Assert.Equal(0, fixture.CountTableNamed("raw_record"));
        Assert.Equal(0, fixture.CountTableNamed("outbox"));

        string ciphertext = fixture.ReadQuarantine();
        Assert.NotEqual(archive.Ciphertext, ciphertext);
        Assert.DoesNotContain("TEST-ORDER-FROM-OLD-LANE", ciphertext);
        byte[] decrypted = JWT.DecryptBytes(ciphertext, fixture.StorageKey, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM);
        try
        {
            var preserved = JsonSerializer.Deserialize<HistoricalRecord[]>(decrypted, WireJson.Options)!;
            Assert.Equal(fresh.OriginalEnvelopeBytes, preserved[1].OriginalEnvelopeBytes);
            Assert.Equal(known.PriorReceiptId, preserved[0].PriorReceiptId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decrypted);
        }
    }

    [Fact]
    public void WrongRecipientTamperingAndMissingOriginalReceiptDoNotCommit()
    {
        using var fixture = new RecoveryFixture();
        fixture.Approve();
        var record = fixture.Record(sequence: 1);
        var archive = fixture.Export([record]);
        using var wrong = RSA.Create(2048);
        Assert.Equal("HISTORICAL_SCOPE_OR_RECIPIENT_REFUSED", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(archive, recipient: wrong)).Code);

        char first = archive.Ciphertext[0] == 'a' ? 'b' : 'a';
        var changed = archive with { Ciphertext = first + archive.Ciphertext[1..] };
        Assert.Equal("HISTORICAL_MANIFEST_REFUSED", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(changed)).Code);

        var purported = fixture.Export([record with { PriorReceiptId = Guid.NewGuid() }]);
        Assert.Equal("HISTORICAL_PRIOR_RECEIPT_UNVERIFIED", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(purported)).Code);
        Assert.Equal(0, fixture.Count("historical_receipt"));
        Assert.Equal(0, fixture.Count("recovery_export"));
    }

    [Fact]
    public void ConflictRollsBackEveryRecordFromTheSameExportAndKeepsRefusalAudit()
    {
        using var fixture = new RecoveryFixture();
        fixture.Approve();
        var old = fixture.Record(sequence: 1);
        var existing = Assert.Single(fixture.Import(fixture.Export([old])));
        var incoming = fixture.Record(sequence: 2);
        var conflict = fixture.Record(sequence: 1, id: existing.RawId, lexeme: "15.1");
        var changed = fixture.Export([incoming, conflict]);
        Assert.Equal("HISTORICAL_ORIGINAL_ID_CONFLICT", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Import(changed)).Code);
        Assert.Equal(1, fixture.Count("historical_receipt"));
        Assert.Equal(1, fixture.Count("recovery_export"));
        Assert.Equal(1, fixture.CountCode("HISTORICAL_ORIGINAL_ID_CONFLICT"));
    }

    private sealed class RecoveryFixture : IDisposable
    {
        private readonly SyntheticFixture resources = new();
        private readonly string database;
        private readonly RSA recipient = RSA.Create(2048);
        private readonly SignedOwnershipDocument originalAssignment;
        private readonly X509Certificate2 exporter;

        internal RecoveryFixture()
        {
            database = Path.Combine(resources.Directory.FullName, "history.db");
            Store = new HistoricalCustodyStore(database);
            var scope = resources.Scope;
            Requester = new RecoveryActor(Guid.NewGuid(), scope.TenantId, scope.FacilityId, RecoveryCapability.Request);
            Approver = new RecoveryActor(Guid.NewGuid(), scope.TenantId, scope.FacilityId, RecoveryCapability.IndependentlyApprove);
            Importer = new RecoveryActor(Guid.NewGuid(), scope.TenantId, scope.FacilityId, RecoveryCapability.ImportToQuarantine);
            var grant = resources.Grant();
            originalAssignment = resources.Sign(grant);
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=Synthetic historical exporter only", key, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            exporter = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(1));
            var historical = new HistoricalLane(scope.TenantId, scope.FacilityId, scope.GatewayId, grant.AssignmentId, scope.DeviceId,
                grant.Generation, grant.ProfileLockSha256, WireJson.Sha256(originalAssignment.Content));
            Plan = new RecoveryPlan(Guid.NewGuid(), historical, 1, 10, Importer.SubjectId, "reference-recipient",
                PortableHistoricalArchive.KeyFingerprint(recipient), new string('e', 64), Now.AddHours(1), "Synthetic test isolation.");
            Approval = new ApproveRecovery(Plan.CaseId, 1, Guid.NewGuid());
        }

        internal DateTimeOffset Now => resources.Clock.GetUtcNow();
        internal HistoricalCustodyStore Store { get; }
        internal RecoveryPlan Plan { get; }
        internal ApproveRecovery Approval { get; }
        internal RecoveryActor Requester { get; }
        internal RecoveryActor Approver { get; }
        internal RecoveryActor Importer { get; }
        internal RSA StorageKey { get; } = RSA.Create(2048);

        internal void Approve()
        {
            Store.Request(Requester, Plan, Now);
            Store.Approve(Approver, Approval, Now);
        }

        internal HistoricalExport Export(IReadOnlyList<HistoricalRecord> records) =>
            PortableHistoricalArchive.Create(Plan, Approval.ApprovalId, Guid.NewGuid(), records, recipient,
                exporter, Now);

        internal IReadOnlyList<HistoricalReceipt> Import(HistoricalExport archive, RecoveryActor? actor = null,
            RSA? recipient = null, Func<HistoricalLane, Guid, PriorIngressEvidence?>? original = null) =>
            Store.Import(actor ?? Importer, Plan.CaseId, archive,
                new HistoricalExportKey(Plan.Lane, new OwnershipAuthority(OwnershipAuthorityRole.HistoricalExport,
                    WireJson.Sha256(exporter.RawData), Now.AddHours(2), Revoked: false), originalAssignment,
                    resources.Authority(OwnershipAuthorityRole.Assignment), Now),
                recipient ?? this.recipient, StorageKey, "new-quarantine-storage", original ?? ((_, _) => null),
                resources.Clock);

        internal HistoricalRecord Record(long sequence, Guid? id = null, string lexeme = "15.0")
        {
            var bytes = Encoding.ASCII.GetBytes($"DC1|MID=OLD-MID|CTX=TEST-ORDER-FROM-OLD-LANE|R={lexeme}|L=16.00\n");
            string raw = (id ?? Guid.NewGuid()).ToString("D");
            var envelope = new RawEnvelope("1.0", raw, Plan.Lane.GatewayId.ToString("D"),
                Plan.Lane.AssignmentId.ToString("D"), "1", sequence.ToString(System.Globalization.CultureInfo.InvariantCulture),
                resources.Scope.DeviceId.ToString("D"), Plan.Lane.ProfileLockSha256, Guid.NewGuid().ToString("D"),
                WireJson.Utc(Now.AddHours(-1)), "dc.sim.line.v1", "text/plain", "OLD-MID", bytes.Length,
                WireJson.Sha256(bytes), Convert.ToBase64String(bytes));
            return new HistoricalRecord(JsonSerializer.SerializeToUtf8Bytes(envelope, WireJson.Options), null);
        }

        internal long Count(string table)
        {
            if (table is not ("historical_receipt" or "recovery_export"))
                throw new ArgumentOutOfRangeException(nameof(table));
            return (long)Scalar($"SELECT count(*) FROM {table}")!;
        }

        internal long CountTableNamed(string table) => (long)Scalar(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = $filter", table)!;

        internal long CountCode(string code) => (long)Scalar(
            "SELECT count(*) FROM recovery_activity WHERE code = $filter", code)!;

        internal string ReadQuarantine() => (string)Scalar("SELECT quarantine_ciphertext FROM recovery_export")!;

        private object? Scalar(string query, string? filter = null)
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false
            }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = query;
            if (filter is not null)
                command.Parameters.AddWithValue("$filter", filter);
            return command.ExecuteScalar();
        }

        public void Dispose()
        {
            recipient.Dispose();
            exporter.Dispose();
            StorageKey.Dispose();
            resources.Dispose();
        }
    }
}
