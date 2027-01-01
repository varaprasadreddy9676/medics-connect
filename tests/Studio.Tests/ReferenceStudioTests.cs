using DeviceConnect.Contracts;
using DeviceConnect.Studio;
using Xunit;

public sealed class ReferenceStudioTests
{
    private static readonly StudioReferenceParserV1 Approved = new("dc.parser.sim-capture", "2.0.0",
        new string('a', 64), new string('b', 64), "2.0.0");

    [Fact]
    public void ExactFixturePreservesDecimalsAndNormalizesOnlyDeclaredObservationOrder()
    {
        var draft = Draft(new("L", 1), new("R", 2));
        var first = ReferenceStudio.Preview(draft, Approved, [Fixture("FINAL", "REFERENCE_PARSED",
            new(1, "reference.left", "L", "LEFT", "16.000", "16.000", 3, null),
            new(2, "reference.right", "R", "RIGHT", "15.0", "15.0", 1, null))]);
        var second = ReferenceStudio.Preview(draft with { Fields = [draft.Fields[1], draft.Fields[0]] },
            Approved, [Fixture("FINAL", "REFERENCE_PARSED",
            new(1, "reference.left", "L", "LEFT", "16.000", "16.000", 3, null),
            new(2, "reference.right", "R", "RIGHT", "15.0", "15.0", 1, null))]);
        Assert.Equal("DRAFT_ONLY", first.State);
        Assert.Equal("FIXTURES_MATCH", first.ReasonCode);
        Assert.True(Assert.Single(first.Fixtures).MatchesExpected);
        Assert.Equal(first.DraftSha256, second.DraftSha256);
        Assert.Equal(first.DeterministicLockBase64, second.DeterministicLockBase64);
    }

    [Fact]
    public void UnknownParserAndDuplicateSourceBindingFailClosed()
    {
        var fixture = Fixture("FINAL", "REFERENCE_PARSED");
        Assert.Equal("STUDIO_DRAFT_INVALID", ReferenceStudio.Preview(Draft(new("R", 1), new("R", 2)), Approved, [fixture]).ReasonCode);
        var unapproved = Draft(new("R", 1), new("L", 2)) with { Parser = Approved with { ArchiveSha256 = new string('c', 64) } };
        Assert.Equal("STUDIO_DRAFT_INVALID", ReferenceStudio.Preview(unapproved, Approved, [fixture]).ReasonCode);
        Assert.Equal("STUDIO_DRAFT_INVALID", ReferenceStudio.Preview(unapproved with { Parser = Approved, Transport = "PUBLIC_TCP" },
            Approved, [fixture]).ReasonCode);
    }

    [Fact]
    public void MalformedAndNonfinalFixturesExposeOnlyTypedResults()
    {
        var draft = Draft(new("R", 1), new("L", 2));
        var raw = "DC2|BAD=synthetic\n"u8.ToArray();
        var malformed = new StudioFixtureV1(Guid.NewGuid().ToString("D"), Convert.ToBase64String(raw), WireJson.Sha256(raw),
            "INVALID_REFERENCE_FRAME", []);
        var run = ReferenceStudio.Preview(draft, Approved, [malformed, Fixture("QC", "REFERENCE_SOURCE_HELD")]);
        Assert.All(run.Fixtures, fixture => Assert.True(fixture.MatchesExpected));
        Assert.All(run.Fixtures, fixture => Assert.Empty(fixture.Observations));
        var mismatch = ReferenceStudio.Preview(draft, Approved, [malformed with { ExpectedDisposition = "REFERENCE_PARSED" }]);
        Assert.Equal("FIXTURES_DIFFER", mismatch.ReasonCode);
        Assert.False(Assert.Single(mismatch.Fixtures).MatchesExpected);
    }

    [Fact]
    public void RefusesChangedOrNoncanonicalBytesAndRepeatedFixtureId()
    {
        var draft = Draft(new("R", 1), new("L", 2));
        var original = Fixture("PRELIMINARY", "REFERENCE_SOURCE_HELD");
        Assert.Equal("STUDIO_FIXTURE_SET_INVALID", ReferenceStudio.Preview(draft, Approved, [original, original]).ReasonCode);
        Assert.Equal("STUDIO_FIXTURE_BYTES_MISMATCH",
            ReferenceStudio.Preview(draft, Approved, [original with { EvidenceBase64 = original.EvidenceBase64 + "\n" }]).ReasonCode);
        Assert.Equal("STUDIO_FIXTURE_BYTES_MISMATCH",
            ReferenceStudio.Preview(draft, Approved, [original with { EvidenceSha256 = new string('0', 64) }]).ReasonCode);
    }

    private static StudioReferenceDraftV1 Draft(params StudioReferenceFieldV1[] fields) =>
        new("1.0", "dc.profile.synthetic-capture", "SIMULATOR_ONLY", "TCP_LOOPBACK", Approved, fields);

    private static StudioFixtureV1 Fixture(string status, string expected, params StudioFixtureObservationV1[] outputs)
    {
        var source = new ReferenceCaptureFrameV2("UNSOLICITED", "SIMULATED-SAMPLE", null, Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), 1, new string('c', 64), status, "15.0", "16.000");
        var exact = source.Encode();
        return new(Guid.NewGuid().ToString("D"), Convert.ToBase64String(exact), WireJson.Sha256(exact), expected, outputs);
    }
}
