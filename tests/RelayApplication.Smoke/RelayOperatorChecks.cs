using System.Text.Json;
using Npgsql;

internal sealed class RelayOperatorChecks(NpgsqlDataSource dataSource, Guid facility, Guid route, Guid foreignRoute)
{
    internal const string Issuer = "https://relay-operator.synthetic.invalid";
    internal const string Subject = "scoped-operator";
    private readonly ReviewStore control = new(dataSource);
    private readonly TokenActor actor = new(Issuer, Subject, ["relay:read"], facility);

    internal async Task AssertAsync(string handoff, string grant, string application, CancellationToken ct)
    {
        var reply = await Read(actor, route, ct);
        var page = reply.Payload ?? throw new InvalidOperationException("Relay operator status page missing.");
        var row = page.GetProperty("events").EnumerateArray().Single();
        Verify(reply.Status == 200 && page.GetProperty("routeId").GetGuid() == route &&
            row.GetProperty("handoffState").GetString() == handoff && row.GetProperty("grantState").GetString() == grant &&
            row.GetProperty("applicationState").GetString() == application, "exact independent states");
        Verify(!row.TryGetProperty("externalCommitRef", out _) && !row.TryGetProperty("evidenceBody", out _), "safe projection");
        if (application == "APPLICATION_CONFIRMED")
        {
            var evidence = row.GetProperty("application");
            Verify(evidence.GetProperty("applicationReceiptId").GetGuid() != Guid.Empty &&
                evidence.GetProperty("cloudAcceptanceId").GetGuid() != Guid.Empty, "independent evidence references");
        }
    }

    internal async Task AssertAuthorizationAsync(string expected, bool hasWindow, CancellationToken ct)
    {
        var reply = await Read(actor, route, ct);
        var page = reply.Payload ?? throw new InvalidOperationException("Relay operator status page missing.");
        var authorization = page.GetProperty("authorization");
        var kind = hasWindow ? JsonValueKind.String : JsonValueKind.Null;
        Verify(reply.Status == 200 && authorization.GetProperty("state").GetString() == expected &&
            authorization.GetProperty("startsAtUtc").ValueKind == kind && authorization.GetProperty("expiresAtUtc").ValueKind == kind,
            "route grant state and validity window");
        if (expected is "GRANT_EXPIRED" or "GRANT_MISSING_OR_REVOKED")
            Verify(page.GetProperty("currentGrant").ValueKind == JsonValueKind.Null, "unusable grant is not current");
    }

    internal async Task AssertOperationalCountsAsync(string relayState, CancellationToken ct)
    {
        var operational = actor with { Scopes = ["ops:read"] };
        var reply = await control.ScopedAsync(operational, "ops:read", "HUMAN", (tx, p) => ReviewStore.OperationalHealthAsync(tx, p, ct), ct);
        Verify(reply.Status == 200 && reply.Payload is not null, "operational snapshot");
        var payload = reply.Payload!.Value;
        var acquisition = payload.GetProperty("captureAcquisition");
        Verify(acquisition.GetProperty("availability").GetString() == "AVAILABLE" &&
            acquisition.GetProperty("pending").GetInt64() == 1 && acquisition.GetProperty("leased").GetInt64() == 0 &&
            acquisition.GetProperty("held").GetInt64() == 0 && acquisition.GetProperty("oldestPendingAgeSeconds").GetInt64() >= 120,
            "exact scoped capture parser queue and age");
        AssertCount("captureCommands", "REQUESTED");
        AssertCount("capturePolicy", "HELD");
        AssertCount("relayOutcomes", relayState);
        var relay = payload.GetProperty("relayOutcomes");
        var hasPendingAge = relay.TryGetProperty("oldestPendingAgeSeconds", out var relayAge);
        Verify(relayState == "APPLICATION_CONFIRMED" ? !hasPendingAge : hasPendingAge && relayAge.GetInt64() >= 0,
            "only an unconfirmed relay event has a pending age");
        Verify((await control.ScopedAsync(actor, "ops:read", "HUMAN", (tx, p) => ReviewStore.OperationalHealthAsync(tx, p, ct), ct)).Status == 403,
            "relay details scope cannot read the operations aggregate");

        void AssertCount(string group, string state)
        {
            var selected = payload.GetProperty(group);
            Verify(selected.GetProperty("availability").GetString() == "AVAILABLE", $"{group} available");
            var entry = selected.GetProperty("counts").EnumerateArray().Single();
            Verify(entry.GetProperty("state").GetString() == state && entry.GetProperty("count").GetInt64() == 1 &&
                entry.EnumerateObject().Count() == 2, $"{group} exact scoped count and safe fields");
        }
    }

    internal async Task AssertScopeAsync(CancellationToken ct)
    {
        Verify((await Read(actor, foreignRoute, ct)).Status == 404, "foreign route hidden by scope");
        Verify((await Read(actor with { Scopes = [] }, route, ct)).Status == 403, "missing token scope refused");
        Verify((await Read(actor with { Facility = Guid.NewGuid() }, route, ct)).Status == 403, "foreign facility refused");
        Verify((await control.ScopedAsync(actor, "relay:read", "DESTINATION_CLIENT", (tx, principal) =>
            ReviewStore.RelayEventsAsync(tx, principal, route, 0, 1, ct), ct)).Status == 403, "wrong principal kind refused");
        var next = await control.ScopedAsync(actor, "relay:read", "HUMAN", (tx, principal) =>
            ReviewStore.RelayEventsAsync(tx, principal, route, 1, 1, ct), ct);
        Verify(next.Payload?.GetProperty("events").GetArrayLength() == 0 &&
            next.Payload?.GetProperty("nextCursor").ValueKind == JsonValueKind.Null, "page cursor excludes prior events");
    }

    private Task<Reply> Read(TokenActor token, Guid requestedRoute, CancellationToken ct) =>
        control.ScopedAsync(token, "relay:read", "HUMAN", (tx, principal) =>
            ReviewStore.RelayEventsAsync(tx, principal, requestedRoute, 0, 1, ct), ct);

    private static void Verify(bool result, string check)
    {
        if (!result)
            throw new InvalidOperationException("Relay operator status failed. " + check);
    }
}
