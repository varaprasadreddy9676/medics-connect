using DeviceConnect.Contracts;
using DeviceConnect.Studio;

internal static partial class ControlRoutes
{
    private static void MapStudioRegistry(RouteGroupBuilder scoped)
    {
        var versions = scoped.MapGroup("/v1/studio/profile-versions");
        versions.MapGet("", (HttpContext http, ReviewStore store, int? limit, CancellationToken ct) =>
            limit is < 1 or > 50 ? Task.FromResult(Format(http, Reply.Error(400, "INVALID_LIMIT"))) :
                Run(http, store, "studio:preview", "HUMAN",
                    (tx, p) => ReviewStore.ListStudioVersionsAsync(tx, p, limit ?? 30, ct), ct));
        versions.MapPost("", (HttpContext http, ReviewStore store, StudioFixtureApproval approval, CancellationToken ct) =>
            Write<ReferenceStudioRequest>(http, store, "studio:draft", "HUMAN", true, r => r.IsValid(),
                (tx, p, body, key) => ReviewStore.CreateStudioVersionAsync(tx, p, body, key, approval, ct), ct));
        versions.MapGet("/{id}", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, version => Run(http, store, "studio:preview", "HUMAN",
                (tx, p) => ReviewStore.ReadStudioVersionReplyAsync(tx, p, version, ct), ct)));
        versions.MapPost("/{id}/review", (HttpContext http, ReviewStore store, string id, StudioFixtureApproval approval, CancellationToken ct) =>
            WithId(http, id, version => Write<StudioReviewRequest>(http, store, "studio:review", "HUMAN", true,
                r => r.IsValid(), (tx, p, r, key) => ReviewStore.ReviewStudioVersionAsync(tx, p, version, r, key, approval, ct), ct)));
        versions.MapPost("/{id}/publish", (HttpContext http, ReviewStore store, string id, StudioFixtureApproval approval, CancellationToken ct) =>
            WithId(http, id, version => Write<StudioPublishRequest>(http, store, "studio:publish", "HUMAN", true,
                r => r.IsValid(), (tx, p, r, key) => ReviewStore.PublishStudioVersionAsync(tx, p, version, r, key,
                    http.RequestServices.GetService<StudioPublicationSigner>(), approval, ct), ct)));
        versions.MapPost("/{id}/deployment-authorizations", (HttpContext http, ReviewStore store, string id, StudioFixtureApproval approval, CancellationToken ct) =>
            WithId(http, id, version => Write<StudioDeploymentRequest>(http, store, "studio:deploy", "HUMAN", true,
                r => r.IsValid(), (tx, p, r, key) => ReviewStore.AuthorizeStudioHandoffAsync(tx, p, version, r, key,
                    http.RequestServices.GetService<StudioPublicationSigner>(), approval, ct), ct)));
    }
}

internal sealed record StudioProofIdentity(string DraftSha256, string FixtureSetSha256, string PreviewSha256)
{
    internal bool IsValid() => WireJson.IsDigest(DraftSha256) && WireJson.IsDigest(FixtureSetSha256) && WireJson.IsDigest(PreviewSha256);
}

internal sealed record StudioReviewRequest(string SchemaVersion, StudioProofIdentity Proof, bool Approve, string ReasonCode)
{
    internal bool IsValid() => SchemaVersion == "1.0" && Proof is { } && Proof.IsValid() &&
        ReasonCode is { Length: >= 1 and <= 64 } && ReasonCode[0] is >= 'A' and <= 'Z' &&
        ReasonCode.All(c => c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_');
}

internal sealed record StudioPublishRequest(string SchemaVersion, Guid ReviewId, StudioProofIdentity Proof)
{
    internal bool IsValid() => SchemaVersion == "1.0" && ReviewId != Guid.Empty && Proof is { } && Proof.IsValid();
}

internal sealed record StudioDeploymentRequest(string SchemaVersion, Guid PublicationId, string ManifestSha256, string DraftSha256)
{
    internal bool IsValid() => SchemaVersion == "1.0" && PublicationId != Guid.Empty &&
        WireJson.IsDigest(ManifestSha256) && WireJson.IsDigest(DraftSha256);
}
