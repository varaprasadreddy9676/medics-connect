using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Studio;

public sealed record StudioSuggestionGrant(Guid TenantId, Guid FacilityId, Guid ActorId, string ApprovedProvider,
    DateTimeOffset ExpiresAt, int DailyRequestLimit, int RequestsAlreadyCommitted);

public sealed record StudioProviderDraftRequest(string SchemaVersion, string ProfileFamily,
    string[] AllowedFirstFields, int FixtureCount, bool HasApprovedBaseline);

public sealed record StudioProviderDraftResponse(string SchemaVersion, string FirstField, string ReasonCode);

public sealed record StudioSuggestionV1(string State, string Code, StudioReferenceDraftV1? Draft,
    StudioDraftPreviewV1? Preview);

public interface IStudioDraftProvider
{
    string ConfiguredIdentity { get; }
    Task<ReadOnlyMemory<byte>> SuggestAsync(StudioProviderDraftRequest request, CancellationToken cancellationToken);
}

public static class StudioSuggestions
{
    public static async Task<StudioSuggestionV1> ProposeAsync(StudioReferenceDraftV1 baseline,
        StudioReferenceParserV1 approvedReference, IReadOnlyList<StudioFixtureV1> fixtures,
        StudioSuggestionGrant? grant, IStudioDraftProvider? provider, StudioFixtureApproval approval, TimeProvider clock,
        CancellationToken cancellationToken)
    {
        if (provider is null)
            return Held("STUDIO_PROVIDER_DISABLED");
        if (grant is null || grant.TenantId == Guid.Empty || grant.FacilityId == Guid.Empty || grant.ActorId == Guid.Empty ||
            grant.ApprovedProvider != provider.ConfiguredIdentity || grant.ExpiresAt <= clock.GetUtcNow() ||
            grant.DailyRequestLimit is < 1 or > 100 || grant.RequestsAlreadyCommitted < 0 ||
            grant.RequestsAlreadyCommitted >= grant.DailyRequestLimit)
            return Held("STUDIO_PROVIDER_NOT_APPROVED");

        if (approval.Normalize(fixtures) is not { } exactFixtures)
            return Held("STUDIO_SYNTHETIC_FIXTURE_REQUIRED");

        var prior = ReferenceStudio.Preview(baseline, approvedReference, exactFixtures);
        if (prior.State != "DRAFT_ONLY" || prior.Fixtures.All(fixture => fixture.Disposition != "REFERENCE_PARSED"))
            return Held("STUDIO_REFERENCE_BASELINE_UNAVAILABLE");

        var approvedRequest = new StudioProviderDraftRequest("1.0", "SYNTHETIC_REFERENCE_CAPTURE",
            ["R", "L"], prior.Fixtures.Length, HasApprovedBaseline: true);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        StudioProviderDraftResponse? proposal;
        try
        {
            var reply = await provider.SuggestAsync(approvedRequest, deadline.Token).WaitAsync(deadline.Token);
            if (reply.Length is < 1 or > 1024)
                return Held("STUDIO_PROVIDER_RESPONSE_INVALID");
            proposal = JsonSerializer.Deserialize<StudioProviderDraftResponse>(reply.Span, WireJson.Options);
        }
        catch (JsonException)
        {
            return Held("STUDIO_PROVIDER_RESPONSE_INVALID");
        }
        catch (Exception error) when (!cancellationToken.IsCancellationRequested &&
            error is OperationCanceledException or HttpRequestException or IOException or TimeoutException)
        {
            return Held("STUDIO_PROVIDER_UNAVAILABLE");
        }

        if (grant.ExpiresAt <= clock.GetUtcNow())
            return Held("STUDIO_PROVIDER_NOT_APPROVED");
        if (proposal is not { SchemaVersion: "1.0", FirstField: "R" or "L" } ||
            (proposal.FirstField, proposal.ReasonCode) is not
                (("R", "REFERENCE_RIGHT_FIRST") or ("L", "REFERENCE_LEFT_FIRST")))
            return Held("STUDIO_PROVIDER_RESPONSE_INVALID");

        var draft = baseline with { Fields = [new(proposal.FirstField, 1), new(proposal.FirstField == "R" ? "L" : "R", 2)] };
        return new("DRAFT_ONLY", "STUDIO_SUGGESTION_REVIEW_REQUIRED", draft,
            ReferenceStudio.Preview(draft, approvedReference, exactFixtures));
    }

    private static StudioSuggestionV1 Held(string code) => new("HELD", code, null, null);
}
