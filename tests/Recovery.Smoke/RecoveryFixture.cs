using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Npgsql;

internal sealed class RecoveryFixture(OwnershipScope scope, HistoricalLane lane,
    SignedOwnershipDocument assignment, X509Certificate2 originalSigner, X509Certificate2 exporter,
    DateTimeOffset now, string recipientSha)
{
    internal Guid Origin { get; } = Guid.NewGuid();
    internal Guid Requester { get; } = Guid.NewGuid();
    internal Guid Reviewer { get; } = Guid.NewGuid();
    internal Guid Importer { get; } = Guid.NewGuid();
    internal Guid ForeignReviewer { get; } = Guid.NewGuid();
    internal Guid ReviewerAliasOfRequester { get; } = Guid.NewGuid();
    internal Guid ApprovalId { get; } = Guid.NewGuid();
    internal Guid PriorReceipt { get; } = Guid.NewGuid();
    internal RecoveryPlan Plan => new(caseId, lane, 1, 6, Importer, RecipientKeyId, recipientSha,
        isolation, now.AddMinutes(40), "Synthetic independent history recovery fixture.");
    internal HistoricalRecord PriorRecord => Raw(priorRaw, 1, "15.0", priorEpoch) with { PriorReceiptId = PriorReceipt };
    internal string RecipientKeyId => "synthetic-recovery-recipient";

    private readonly Guid caseId = Guid.NewGuid();
    private readonly Guid priorRaw = Guid.NewGuid();
    private readonly Guid priorEpoch = Guid.NewGuid();
    private readonly Guid foreignTenant = Guid.NewGuid();
    private readonly Guid foreignFacility = Guid.NewGuid();
    private readonly Guid newGateway = Guid.NewGuid();
    private readonly Guid newAssignment = Guid.NewGuid();
    private readonly string isolation = new('d', 64);

    internal async Task InitializeAsync(NpgsqlConnection admin, string issuer, CancellationToken ct)
    {
        await Execute(admin, """
            CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_recovery NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_test_recovery LOGIN NOBYPASSRLS;
            GRANT dc_recovery TO dc_test_recovery
            """, ct);
        foreach (var file in new[] { "001_ingress.sql", "008_recovery.sql" })
            await Execute(admin, await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, file), ct), ct);

        await Execute(admin, """
            INSERT INTO dc.facility VALUES (@tenant, @facility), (@foreign_tenant, @foreign_facility);
            INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint,revoked_at)
            VALUES (@tenant,@facility,@gateway,@old_fingerprint,clock_timestamp()),
                (@tenant,@facility,@new_gateway,@new_fingerprint,NULL);
            INSERT INTO dc.assignment(tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,
                profile_lock,active,expected_sequence)
            VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,false,2),
                (@tenant,@facility,@new_assignment,2,@new_gateway,@device,@profile,true,1);
            INSERT INTO dc.recovery_recipient(tenant_id,facility_id,key_id,public_key_sha)
            VALUES (@tenant,@facility,@recipient,@public_key);
            INSERT INTO dc.recovery_origin(tenant_id,facility_id,origin_id,gateway_id,assignment_id,generation,
                device_id,profile_lock,original_assignment_sha,original_assignment,assignment_signature,assignment_signer_sha,
                assignment_verified_at,assignment_trust_expires_at,export_signer_sha,export_trust_expires_at,isolation_evidence_sha)
            VALUES (@tenant,@facility,@origin,@gateway,@assignment,1,@device,@profile,@original_sha,@original,@signature,
                @original_signer,@now,@trusted_until,@export_signer,@trusted_until,@isolation)
            """, ct, ("tenant", scope.TenantId), ("facility", scope.FacilityId), ("foreign_tenant", foreignTenant),
            ("foreign_facility", foreignFacility), ("gateway", scope.GatewayId), ("new_gateway", newGateway),
            ("new_assignment", newAssignment), ("old_fingerprint", scope.GatewayCertificateSha256),
            ("new_fingerprint", new string('e', 64)), ("assignment", lane.AssignmentId), ("device", scope.DeviceId),
            ("profile", lane.ProfileLockSha256), ("recipient", RecipientKeyId), ("public_key", recipientSha),
            ("origin", Origin), ("original_sha", lane.OriginalSignedAssignmentSha256), ("original", assignment.Content),
            ("signature", assignment.DetachedCms), ("original_signer", WireJson.Sha256(originalSigner.RawData)),
            ("now", now.UtcDateTime), ("trusted_until", now.AddHours(1).UtcDateTime),
            ("export_signer", WireJson.Sha256(exporter.RawData)), ("isolation", isolation));

        await Execute(admin, """
            INSERT INTO dc.recovery_principal(issuer,subject,client_id,tenant_id,facility_id,actor_id,role) VALUES
            (@issuer,@requester_subject,'operators',@tenant,@facility,@requester,'REQUESTER'),
            (@issuer,@reviewer_subject,'operators',@tenant,@facility,@reviewer,'REVIEWER'),
            (@issuer,@alias_subject,'operators',@tenant,@facility,@requester,'REVIEWER'),
            (@issuer,@foreign_subject,'operators',@foreign_tenant,@foreign_facility,@foreign_reviewer,'REVIEWER'),
            (@issuer,@importer_subject,'import-client',@tenant,@facility,@importer,'IMPORTER')
            """, ct, ("issuer", issuer), ("tenant", scope.TenantId), ("facility", scope.FacilityId),
            ("foreign_tenant", foreignTenant), ("foreign_facility", foreignFacility),
            ("requester_subject", Requester.ToString("D")), ("requester", Requester),
            ("reviewer_subject", Reviewer.ToString("D")), ("reviewer", Reviewer),
            ("alias_subject", ReviewerAliasOfRequester.ToString("D")),
            ("foreign_subject", ForeignReviewer.ToString("D")), ("foreign_reviewer", ForeignReviewer),
            ("importer_subject", Importer.ToString("D")), ("importer", Importer));

        var envelope = JsonSerializer.Deserialize<RawEnvelope>(PriorRecord.OriginalEnvelopeBytes, WireJson.Options)!;
        await Execute(admin, """
            INSERT INTO dc.raw_record(tenant_id,facility_id,raw_id,assignment_id,generation,sequence,gateway_id,
                device_id,profile_lock,envelope,payload)
            VALUES (@tenant,@facility,@raw,@assignment,1,1,@gateway,@device,@profile,CAST(@envelope AS jsonb),@payload);
            INSERT INTO dc.receipt(tenant_id,facility_id,raw_id,receipt_id)
            VALUES (@tenant,@facility,@raw,@receipt)
            """, ct, ("tenant", scope.TenantId), ("facility", scope.FacilityId), ("raw", priorRaw),
            ("assignment", lane.AssignmentId), ("gateway", lane.GatewayId), ("device", lane.DeviceId),
            ("profile", lane.ProfileLockSha256), ("envelope", JsonSerializer.Serialize(envelope, WireJson.Options)),
            ("payload", envelope.DecodePayload()), ("receipt", PriorReceipt));
    }

    internal HistoricalRecord Raw(Guid raw, long sequence, string value, Guid? sourceEpoch = null)
    {
        var payload = Encoding.ASCII.GetBytes($"DC1|MID=RECOVERY-SMOKE|CTX=HISTORICAL-TEST|R={value}|L=15.0\n");
        var envelope = new RawEnvelope("1.0", raw.ToString("D"), lane.GatewayId.ToString("D"),
            lane.AssignmentId.ToString("D"), lane.Generation.ToString(CultureInfo.InvariantCulture),
            sequence.ToString(CultureInfo.InvariantCulture), lane.DeviceId.ToString("D"), lane.ProfileLockSha256,
            (sourceEpoch ?? Guid.NewGuid()).ToString("D"), WireJson.Utc(now.AddMinutes(-2)), "dc.sim.line.v1", "text/plain",
            "RECOVERY-SMOKE", payload.Length, WireJson.Sha256(payload), Convert.ToBase64String(payload));
        return new HistoricalRecord(JsonSerializer.SerializeToUtf8Bytes(envelope, WireJson.Options), null);
    }

    internal async Task VerifyIsolationAsync(NpgsqlConnection admin, CancellationToken ct)
    {
        await using var check = new NpgsqlCommand("""
            SELECT (SELECT count(*) FROM dc.raw_record),
                (SELECT expected_sequence FROM dc.assignment WHERE assignment_id = @active),
                (SELECT count(*) FROM dc.historical_recovery_receipt),
                (SELECT count(*) FROM dc.historical_recovery_export),
                (SELECT count(*) FROM dc.historical_recovery_audit WHERE code = 'HISTORICAL_ORIGINAL_ID_CONFLICT'),
                has_table_privilege('dc_test_recovery', 'dc.raw_record', 'INSERT'),
                has_table_privilege('dc_test_recovery', 'dc.historical_recovery_receipt', 'UPDATE')
            """, admin);
        check.Parameters.AddWithValue("active", newAssignment);
        await using var result = await check.ExecuteReaderAsync(ct);
        if (!await result.ReadAsync(ct) || result.GetInt64(0) != 1 || result.GetInt64(1) != 1 ||
            result.GetInt64(2) != 2 || result.GetInt64(3) != 1 || result.GetInt64(4) != 1 ||
            result.GetBoolean(5) || result.GetBoolean(6))
            throw new InvalidOperationException("Recovery changed active state, partially committed conflict, or had excessive privilege.");
    }

    private static async Task Execute(NpgsqlConnection database, string sql, CancellationToken ct,
        params (string Name, object Value)[] parameters)
    {
        await using var command = new NpgsqlCommand(sql, database);
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        await command.ExecuteNonQueryAsync(ct);
    }
}
