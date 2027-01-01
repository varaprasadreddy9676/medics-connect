using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Studio;
using Xunit;

public sealed class StudioSuggestionTests
{
    [Fact]
    public async Task ProviderReceivesOnlyTheBoundedFeatureSetAndReturnsOnlyADraft()
    {
        var data = Fixture();
        var provider = new FixtureProvider("""{"schemaVersion":"1.0","firstField":"L","reasonCode":"REFERENCE_LEFT_FIRST"}""");
        var result = await StudioSuggestions.ProposeAsync(data.Draft, data.Draft.Parser, [data.Fixture], Grant(),
            provider, Approved(data.Fixture), TimeProvider.System, TestContextToken);
        Assert.Equal("DRAFT_ONLY", result.State);
        Assert.Equal("STUDIO_SUGGESTION_REVIEW_REQUIRED", result.Code);
        Assert.Equal("L", result.Draft!.Fields[0].SourceField);
        Assert.Equal("FIXTURES_DIFFER", result.Preview!.ReasonCode);
        var sent = JsonSerializer.Serialize(provider.Request, WireJson.Options);
        Assert.DoesNotContain(data.Fixture.EvidenceBase64, sent);
        Assert.DoesNotContain(data.Fixture.EvidenceSha256, sent);
        Assert.DoesNotContain(data.Draft.ProfileId, sent);
        Assert.DoesNotContain("15.0", sent);
    }

    [Fact]
    public async Task DisabledRevokedOrExhaustedGrantNeverInvokesProvider()
    {
        var data = Fixture();
        var provider = new FixtureProvider("{}");
        foreach (var (grant, configured, code) in new (StudioSuggestionGrant?, FixtureProvider?, string)[]
        {
            (Grant(), null, "STUDIO_PROVIDER_DISABLED"),
            (null, provider, "STUDIO_PROVIDER_NOT_APPROVED"),
            (Grant() with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1) }, provider, "STUDIO_PROVIDER_NOT_APPROVED"),
            (Grant() with { ApprovedProvider = "unapproved-provider" }, provider, "STUDIO_PROVIDER_NOT_APPROVED"),
            (Grant() with { RequestsAlreadyCommitted = 3 }, provider, "STUDIO_PROVIDER_NOT_APPROVED"),
        })
        {
            var result = await StudioSuggestions.ProposeAsync(data.Draft, data.Draft.Parser, [data.Fixture], grant,
                configured, Approved(data.Fixture), TimeProvider.System, TestContextToken);
            Assert.Equal(code, result.Code);
        }
        Assert.Null(provider.Request);
    }

    [Theory]
    [InlineData("""{"schemaVersion":"1.0","firstField":"R","reasonCode":"REFERENCE_RIGHT_FIRST","activate":true}""")]
    [InlineData("""{"schemaVersion":"1.0","firstField":"R","reasonCode":"REFERENCE_LEFT_FIRST"}""")]
    [InlineData("""{"schemaVersion":"1.0","firstField":"L","firstField":"R","reasonCode":"REFERENCE_RIGHT_FIRST"}""")]
    [InlineData("""{"schemaVersion":"1.0","firstField":"X","reasonCode":"REFERENCE_RIGHT_FIRST"}""")]
    public async Task UnrecognizedProviderOutputCannotChangeTheDraft(string output)
    {
        var data = Fixture();
        var result = await StudioSuggestions.ProposeAsync(data.Draft, data.Draft.Parser, [data.Fixture], Grant(),
            new FixtureProvider(output), Approved(data.Fixture), TimeProvider.System, TestContextToken);
        Assert.Equal("STUDIO_PROVIDER_RESPONSE_INVALID", result.Code);
        Assert.Null(result.Draft);
    }

    [Fact]
    public async Task WellFormedUnapprovedFixtureNeverInvokesProvider()
    {
        var data = Fixture();
        var provider = new FixtureProvider("{}");
        var result = await StudioSuggestions.ProposeAsync(data.Draft, data.Draft.Parser, [data.Fixture], Grant(),
            provider, new StudioFixtureApproval([]), TimeProvider.System, TestContextToken);
        Assert.Equal("STUDIO_SYNTHETIC_FIXTURE_REQUIRED", result.Code);
        Assert.Null(provider.Request);
    }

    private static StudioFixtureApproval Approved(StudioFixtureV1 fixture) => new([fixture.EvidenceSha256]);

    private static CancellationToken TestContextToken => CancellationToken.None;

    private static StudioSuggestionGrant Grant() => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        "reference-fixture", DateTimeOffset.UtcNow.AddMinutes(1), 3, 0);

    private static (StudioReferenceDraftV1 Draft, StudioFixtureV1 Fixture) Fixture()
    {
        var parser = new StudioReferenceParserV1("dc.parser.sim-capture", "2.0.0", new string('a', 64), new string('b', 64), "2.0.0");
        var draft = new StudioReferenceDraftV1("1.0", "dc.profile.synthetic-reference", "SIMULATOR_ONLY", "TCP_LOOPBACK", parser,
            [new("R", 1), new("L", 2)]);
        var raw = new ReferenceCaptureFrameV2("UNSOLICITED", "SIMULATED-SAMPLE", null, Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), 1, new string('c', 64), "FINAL", "15.0", "16.00").Encode();
        var fixture = new StudioFixtureV1(Guid.NewGuid().ToString("D"), Convert.ToBase64String(raw), WireJson.Sha256(raw),
            "REFERENCE_PARSED", [
                new(1, "reference.right", "R", "RIGHT", "15.0", "15.0", 1, null),
                new(2, "reference.left", "L", "LEFT", "16.00", "16.00", 2, null)
            ]);
        return (draft, fixture);
    }

    private sealed class FixtureProvider(string response) : IStudioDraftProvider
    {
        public string ConfiguredIdentity => "reference-fixture";
        public StudioProviderDraftRequest? Request { get; private set; }

        public Task<ReadOnlyMemory<byte>> SuggestAsync(StudioProviderDraftRequest request, CancellationToken cancellationToken)
        {
            Request = request;
            return Task.FromResult<ReadOnlyMemory<byte>>(Encoding.UTF8.GetBytes(response));
        }
    }
}
