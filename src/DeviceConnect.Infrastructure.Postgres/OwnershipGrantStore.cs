namespace DeviceConnect.Infrastructure.Postgres;

public sealed record OwnershipGrantState(Guid GatewayId, long TrustEpoch, DateTimeOffset TrustedUtc,
    DateTimeOffset TrustExpiresAtUtc);

public sealed partial class IngressStore
{
    public Task<OwnershipGrantState?> CurrentOwnershipGrantAsync(string fingerprint, string grantDigest,
        CancellationToken ct) => InGatewayTransactionAsync<OwnershipGrantState?>(fingerprint, async (tx, gateway) =>
    {
        await using var command = Command(tx, """
            SELECT * FROM dc.current_ownership_grant(@tenant, @facility, @gateway, @certificate, @grant)
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
            ("certificate", fingerprint), ("grant", grantDigest));
        await using var row = await command.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct)
            ? new OwnershipGrantState(gateway.Id, row.GetInt64(0), row.GetDateTime(1), row.GetDateTime(2))
            : null;
    }, ct);
}
