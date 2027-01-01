using System.Text.Json;
using DeviceConnect.Contracts;

internal static class IssuanceSmoke
{
    internal static async Task VerifyAsync(ReviewStore store, Site a, Site b)
    {
        var id = Guid.NewGuid().ToString();
        var source = new IssueContextRequest("2.0", "1", new string('a', 64), "urn:dc:demo:order",
            "ORDER", "TEST-REUSABLE-001", id, null);
        var created = await Issue(a, source, "issue-a");
        var first = Body(created, 201);
        var context = first.GetProperty("contextId").GetGuid();
        Require(first.GetProperty("issuanceId").GetString() == id);
        var token = first.GetProperty("correlationToken").GetString()!;
        var replay = Body(await Issue(a, source, "issue-a"), 200);
        Require(replay.GetProperty("correlationToken").GetString() == token);
        Require(first.GetProperty("correlationSha256").GetString() ==
            WireJson.Sha256(System.Text.Encoding.ASCII.GetBytes(token)));

        Require((await Issue(a, source with { ExternalIdentifier = "CHANGED" }, "issue-a")).Status == 409);
        Require((await Issue(a, source with { Issuer = "urn:dc:unknown" }, "unapproved-issuer")).Status == 403);
        Require((await Issue(a, source with { IssuanceId = Guid.NewGuid().ToString() }, "unclosed")).Status == 409);
        Require((await Issue(a, source with { ExternalIdentifier = "OTHER" }, "issuance-uuid-reuse")).Status == 409);
        var separate = Body(await Issue(b, source, "issue-b"), 201);
        Require(separate.GetProperty("contextId").GetGuid() != context);

        var close = new IssueRevisionRequest("2.0", "2", new string('b', 64), 1, "CANCELLED");
        Require((await Revise(b, context, close, "cross-tenant")).Status == 404);
        Require((await Revise(a, context, close with { SourceVersion = "1" }, "old-source")).Status == 409);
        Require((await Revise(a, context, close with { ExpectedVersion = 2 }, "wrong-expected")).Status == 409);
        Require(Body(await Revise(a, context, close, "cancel"), 201).GetProperty("contextVersion").GetInt32() == 2);
        Require((await Revise(a, context, close, "cancel")).Status == 200);
        Require((await Revise(a, context, close with { ExpectedVersion = 2, SourceVersion = "3", State = "ACTIVE" },
            "reactivation")).Status == 409);

        var replacements = await Task.WhenAll(
            Issue(a, source with { IssuanceId = Guid.NewGuid().ToString() }, "reissue-1"),
            Issue(a, source with { IssuanceId = Guid.NewGuid().ToString() }, "reissue-2"));
        Require(replacements.Count(row => row.Status == 201) == 1 && replacements.Count(row => row.Status == 409) == 1);
        var replacement = Body(replacements.Single(row => row.Status == 201), 201);
        Require(replacement.GetProperty("contextId").GetGuid() != context);
        Require(replacement.GetProperty("correlationToken").GetString() != token);

        Console.WriteLine("Device Connect V2 immutable context issuance, fencing, replay and tenant scope smoke passed.");

        Task<Reply> Issue(Site site, IssueContextRequest request, string key) =>
            store.ScopedAsync(site.ContextActor, "context:write", "CONTEXT_CLIENT",
                (tx, p) => ReviewStore.IssueContextAsync(tx, p, request, key, default), default);
        Task<Reply> Revise(Site site, Guid contextId, IssueRevisionRequest request, string key) =>
            store.ScopedAsync(site.ContextActor, "context:write", "CONTEXT_CLIENT",
                (tx, p) => ReviewStore.IssueRevisionAsync(tx, p, contextId, request, key, default), default);
    }

    private static JsonElement Body(Reply reply, int expected) =>
        reply.Status == expected && reply.Payload is { } body ? body
            : throw new InvalidOperationException($"Expected issuance response {expected}, received {reply.Status}.");

    private static void Require(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("V2 issuance conformance assertion failed.");
    }
}
