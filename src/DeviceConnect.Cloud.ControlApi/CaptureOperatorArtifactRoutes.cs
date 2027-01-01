using DeviceConnect.Contracts;
using DeviceConnect.Artifacts;

internal static partial class ControlRoutes
{
    internal static void MapCaptureOperatorArtifactPreview(RouteGroupBuilder scoped)
    {
        scoped.MapGet("/v2/capture-commands/{id}/artifact-preview", async (HttpContext http, ReviewStore store,
            ArtifactAttachmentService attachments, string id, CancellationToken ct) =>
        {
            if (!WireJson.IsId(id))
                return Format(http, Reply.Error(404, "NOT_FOUND"));
            var actor = ReadActor(http, out var refusal);
            if (actor is null)
                return Format(http, refusal);

            if (!actor.Scopes.Contains("capture:request", StringComparer.Ordinal))
                return Format(http, Reply.Error(403, "SCOPE_FORBIDDEN"));
            Principal? permit = null;
            var authorized = await store.ScopedAsync(actor, "artifact:read", "HUMAN", async (tx, principal) =>
            {
                if (!principal.Scopes.Contains("capture:request", StringComparer.Ordinal))
                    return Reply.Error(403, "SCOPE_FORBIDDEN");
                var exactResult = await ReviewStore.ReadCaptureOperatorResultAsync(tx, principal, Guid.Parse(id), ct);
                if (exactResult.Status != 200)
                    return exactResult;
                permit = principal;
                return Reply.Body(200, true);
            }, ct);
            return permit is { } selected
                ? await attachments.OpenCaptureOperatorPreviewAsync(new(selected.Tenant, selected.Facility),
                    selected.Actor, Guid.Parse(id), ct)
                : Format(http, authorized);
        });
    }
}
