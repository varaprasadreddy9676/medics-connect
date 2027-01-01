using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Cloud.EnrollmentApi;

internal sealed class EnrollmentStore(NpgsqlDataSource database, EnrollmentIssuer issuer)
{
    internal async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        await using var command = database.CreateCommand("""
            SELECT bool_and(COALESCE(has_function_privilege(to_regprocedure(signature), 'EXECUTE'),false))
            FROM unnest(ARRAY[
                'dc.issue_enrollment_grant(text,text,uuid,uuid,uuid,text,text,uuid,bytea,text)',
                'dc.lock_scoped_enrollment_grant(uuid,bytea,bytea,text,uuid,uuid,uuid)',
                'dc.finish_enrollment(uuid,bytea,bytea,text,timestamptz,text,timestamptz,jsonb)',
                'dc.revoke_enrollment_certificate(text,text,uuid,uuid,uuid,text)'
            ]) AS required(signature)
            """);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal async Task<EnrollmentGrantV2?> IssueAsync(EnrollmentActor actor, IssueEnrollmentV2 body, CancellationToken ct)
    {
        var grant = Guid.NewGuid();
        var secretBytes = RandomNumberGenerator.GetBytes(32);
        var code = Base64Url.EncodeToString(secretBytes);
        var digest = SHA256.HashData(secretBytes);
        CryptographicOperations.ZeroMemory(secretBytes);
        var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

        await using var db = await database.OpenConnectionAsync(ct);
        await using var cmd = new NpgsqlCommand("""
            SELECT dc.issue_enrollment_grant(@issuer,@subject,@tenant,@facility,@gateway,@mode,@prior,@grant,@digest,@nonce)
            """, db);
        AddActorScope(cmd, actor, body.TenantId, body.FacilityId, body.GatewayId);
        cmd.Parameters.AddWithValue("mode", body.Mode);
        cmd.Parameters.AddWithValue("prior", NpgsqlDbType.Text, (object?)body.PriorCertificateSha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("grant", grant);
        cmd.Parameters.AddWithValue("digest", digest);
        cmd.Parameters.AddWithValue("nonce", nonce);
        return await cmd.ExecuteScalarAsync(ct) is DateTime expires
            ? new EnrollmentGrantV2("2.0", grant.ToString("D"), code, nonce, WireJson.Utc(expires))
            : null;
    }

    internal Task<RedeemOutcome> RedeemScopedAsync(RedeemScopedEnrollmentV2 body, X509Certificate2? priorCertificate, CancellationToken ct) =>
        body.ExpectedScope is { } expected && expected.IsValid()
            ? RedeemCoreAsync(body.Unscoped(), priorCertificate, expected, ct)
            : Task.FromResult(new RedeemOutcome(null, false));

    internal Task<RedeemOutcome> RedeemAsync(RedeemEnrollmentV2 body, X509Certificate2? priorCertificate, CancellationToken ct) =>
        RedeemCoreAsync(body, priorCertificate, null, ct);

    private async Task<RedeemOutcome> RedeemCoreAsync(RedeemEnrollmentV2 body, X509Certificate2? priorCertificate,
        EnrollmentScopeV2? expected, CancellationToken ct)
    {
        if (body.SchemaVersion != "2.0" || !WireJson.IsId(body.GrantId) ||
            !EnrollmentV2.TryToken(body.Code, out var bytes))
            return new(null, false);

        var codeDigest = SHA256.HashData(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        if (!EnrollmentV2.TryBase64(body.CsrDerBase64, EnrollmentV2.MaxCsrBytes, out var csr) ||
            !EnrollmentV2.TryBase64(body.ProofBase64, EnrollmentV2.MaxProofBytes, out var proof))
            return new(null, false);

        var presented = priorCertificate is null ? null : WireJson.Sha256(priorCertificate.RawData);
        var grantId = Guid.Parse(body.GrantId);
        var requestDigest = SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            body.SchemaVersion, body.GrantId, body.CsrDerBase64, body.ProofBase64, presentedCertificateSha256 = presented
        }, WireJson.Options));

        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        GrantLookup grant;
        var lockSql = expected is null ? "SELECT * FROM dc.lock_enrollment_grant(@grant,@code,@request,@presented)" :
            "SELECT * FROM dc.lock_scoped_enrollment_grant(@grant,@code,@request,@presented,@tenant,@facility,@gateway)";
        await using (var lookup = new NpgsqlCommand(lockSql, db, tx))
        {
            AddRedeemIdentity(lookup, grantId, codeDigest, requestDigest, presented);
            if (expected is not null)
            {
                lookup.Parameters.AddWithValue("tenant", Guid.Parse(expected.TenantId));
                lookup.Parameters.AddWithValue("facility", Guid.Parse(expected.FacilityId));
                lookup.Parameters.AddWithValue("gateway", Guid.Parse(expected.GatewayId));
            }
            await using var reader = await lookup.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
                return new(null, false);
            var result = reader.GetString(0);
            if (result == "REPLAY")
                return new(ReadResponse(reader.GetString(6)), false);
            if (result != "AVAILABLE")
                return new(null, result == "CONFLICT");
            grant = new(reader.GetGuid(1), reader.GetGuid(2), reader.GetGuid(3), reader.GetString(4));
        }

        var certificate = issuer.Issue(grantId, grant.Gateway, grant.Nonce, csr, proof, priorCertificate, DateTimeOffset.UtcNow);
        if (certificate is null)
            return new(null, false);
        var response = new EnrollmentCertificateV2("2.0", grantId.ToString("D"), grant.Tenant.ToString("D"),
            grant.Facility.ToString("D"), grant.Gateway.ToString("D"), Convert.ToBase64String(certificate.Der),
            WireJson.Sha256(certificate.Der), WireJson.Utc(certificate.ValidUntil), null);

        await using var finish = new NpgsqlCommand("""
            SELECT dc.finish_enrollment(@grant,@code,@request,@presented,@prior_until,@certificate,@valid_until,@response)
            """, db, tx);
        AddRedeemIdentity(finish, grantId, codeDigest, requestDigest, presented);
        finish.Parameters.AddWithValue("prior_until", NpgsqlDbType.TimestampTz,
            priorCertificate is null ? DBNull.Value : priorCertificate.NotAfter.ToUniversalTime());
        finish.Parameters.AddWithValue("certificate", response.CertificateSha256);
        finish.Parameters.AddWithValue("valid_until", certificate.ValidUntil);
        finish.Parameters.AddWithValue("response", NpgsqlDbType.Jsonb, JsonSerializer.Serialize(response, WireJson.Options));
        if (await finish.ExecuteScalarAsync(ct) is not string persisted)
            return new(null, false);
        var issued = ReadResponse(persisted);
        await tx.CommitAsync(ct);
        return new(issued, false);
    }

    internal async Task<bool> RevokeAsync(EnrollmentActor actor, RevokeEnrollmentV2 body, CancellationToken ct)
    {
        await using var db = await database.OpenConnectionAsync(ct);
        await using var cmd = new NpgsqlCommand("""
            SELECT dc.revoke_enrollment_certificate(@issuer,@subject,@tenant,@facility,@gateway,@certificate)
            """, db);
        AddActorScope(cmd, actor, body.TenantId, body.FacilityId, body.GatewayId);
        cmd.Parameters.AddWithValue("certificate", body.CertificateSha256);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    private static void AddActorScope(NpgsqlCommand cmd, EnrollmentActor actor, string tenant, string facility, string gateway)
    {
        cmd.Parameters.AddWithValue("issuer", actor.Issuer);
        cmd.Parameters.AddWithValue("subject", actor.Subject);
        cmd.Parameters.AddWithValue("tenant", Guid.Parse(tenant));
        cmd.Parameters.AddWithValue("facility", Guid.Parse(facility));
        cmd.Parameters.AddWithValue("gateway", Guid.Parse(gateway));
    }

    private static void AddRedeemIdentity(NpgsqlCommand cmd, Guid grant, byte[] code, byte[] request, string? presented)
    {
        cmd.Parameters.AddWithValue("grant", grant);
        cmd.Parameters.AddWithValue("code", code);
        cmd.Parameters.AddWithValue("request", request);
        cmd.Parameters.AddWithValue("presented", NpgsqlDbType.Text, (object?)presented ?? DBNull.Value);
    }

    private static EnrollmentCertificateV2 ReadResponse(string json)
    {
        var issued = JsonSerializer.Deserialize<EnrollmentCertificateV2>(json, WireJson.Options)
            ?? throw new InvalidDataException("The enrollment result is unavailable.");
        if (issued.PriorOverlapUntilUtc is { } prior)
            return issued with { PriorOverlapUntilUtc = WireJson.Utc(DateTimeOffset.Parse(prior,
                System.Globalization.CultureInfo.InvariantCulture)) };
        return issued;
    }

    private sealed record GrantLookup(Guid Tenant, Guid Facility, Guid Gateway, string Nonce);
}

internal sealed record EnrollmentActor(string Issuer, string Subject);
internal sealed record RedeemOutcome(EnrollmentCertificateV2? Certificate, bool Conflict);
