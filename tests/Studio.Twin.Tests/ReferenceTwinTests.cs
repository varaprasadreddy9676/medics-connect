using System.Text;
using System.Text.Json.Nodes;
using DeviceConnect.Contracts;
using DeviceConnect.Studio.Twin;
using Xunit;

namespace Studio.Twin.Tests;

public sealed class ReferenceTwinTests
{
    [Fact]
    public async Task ExactFixtureDrivesRealLoopbackJournalingAndProducesDeterministicEvidence()
    {
        var fixture = ReadFixture();
        var result = await ReferenceTwin.RunAsync(fixture);
        Assert.Equal("MATCH", result.State);
        Assert.Equal("TWIN_EXPECTATIONS_MATCH", result.ReasonCode);
        Assert.True(WireJson.IsDigest(result.TranscriptSha256));
        Assert.All(result.Sessions, session => Assert.True(session.EvidenceIdentityStable));

        var first = result.Sessions[0];
        Assert.Empty(first.Writes[0].ObservedReplies);
        Assert.True(first.Writes[0].FullyReadAtGateway);
        Assert.Equal("DC1|MID=TWIN-000", Encoding.ASCII.GetString(Convert.FromBase64String(first.Writes[0].BytesBase64)));
        Assert.Equal(["ACK|TWIN-0001\n", "ACK|TWIN-0002\n"], first.Writes[1].ObservedReplies);
        Assert.Equal("0015.0", first.DurableFrames[0].RightLexeme);
        Assert.Equal("16.00", first.DurableFrames[0].LeftLexeme);
        Assert.Equal(fixture.Frames[0].PayloadSha256, first.DurableFrames[0].PayloadSha256);

        var timeout = result.Sessions[1];
        Assert.Equal(["PARTIAL_TIMEOUT"], timeout.ObservedReports);
        Assert.Equal(["PARTIAL_TIMEOUT"], timeout.DurableIncidents);
        Assert.Equal(first.DurableFrames, timeout.DurableFrames);
        Assert.Empty(timeout.Writes[0].ObservedReplies);
        var disconnected = result.Sessions[2];
        Assert.Equal(["PARTIAL_DISCONNECT"], disconnected.DurableIncidents);
        Assert.Equal(timeout.DurableFrames, disconnected.DurableFrames);

        var lost = result.Sessions[3];
        Assert.True(lost.AckSuppressedAfterCommit);
        Assert.Empty(lost.Writes[0].ObservedReplies);
        Assert.Equal(3, lost.DurableFrames.Length);
        Assert.Equal("retried-third", lost.DurableFrames[^1].FrameId);

        var restart = result.Sessions[4];
        Assert.True(restart.JournalReopened);
        Assert.Equal(["ACK|TWIN-0003\n", "NAK|TWIN-0003|CONFLICT\n"], restart.Writes[0].ObservedReplies);
        Assert.Equal(lost.DurableFrames, restart.DurableFrames.Take(3));
        Assert.Equal(Enumerable.Range(1, 8), restart.DurableFrames.Select(frame => frame.Sequence));
        Assert.Equal("CONFLICT", restart.DurableFrames[3].CaptureDisposition);
        Assert.Equal("INVALID", restart.DurableFrames[4].ReferenceGrammar);
        Assert.Equal("QUEUED", restart.DurableFrames[4].CaptureDisposition);
        Assert.Equal("MISSING_CONTEXT", restart.DurableFrames[5].ReferenceGrammar);
        Assert.Equal("CONFLICT", restart.DurableFrames[6].CaptureDisposition);
        Assert.Equal("BAD_FRAME", restart.DurableFrames[7].CaptureDisposition);

        var repeated = await ReferenceTwin.RunAsync(fixture);
        Assert.Equal("MATCH", repeated.State);
        Assert.Equal(result.TranscriptSha256, repeated.TranscriptSha256);
    }

    [Fact]
    public async Task ReportsAnExpectationMismatchWithoutChangingRealReply()
    {
        var fixture = ReadFixture();
        var first = fixture.Sessions[0];
        var incorrect = first.Writes[1] with { ExpectedReplies = ["ACK|TWIN-9999\n", "ACK|TWIN-0002\n"] };
        var result = await ReferenceTwin.RunAsync(fixture with
        {
            Sessions = [first with { Writes = [first.Writes[0], incorrect] }]
        });
        Assert.Equal("DIFF", result.State);
        Assert.Equal("TWIN_EXPECTATIONS_DIFFER", result.ReasonCode);
        var session = Assert.Single(result.Sessions);
        Assert.False(session.MatchesExpected);
        Assert.Equal(["ACK|TWIN-0001\n", "ACK|TWIN-0002\n"], session.Writes[1].ObservedReplies);
    }

    [Fact]
    public async Task WrongDigestAndOutOfRangeSlicesAreRefusedBeforeAnySession()
    {
        var fixture = ReadFixture();
        var wrong = fixture.Frames[0] with { PayloadSha256 = new string('0', 64) };
        var drift = await ReferenceTwin.RunAsync(fixture with { Frames = [wrong, .. fixture.Frames.Skip(1)] });
        Assert.Equal("REFUSED", drift.State);
        Assert.Equal("TWIN_FRAME_DIGEST_MISMATCH", drift.ReasonCode);
        Assert.Empty(drift.Sessions);

        var first = fixture.Sessions[0];
        var wrongSlice = first.Writes[0] with { Slices = [new("split-first", int.MaxValue, 1)] };
        var range = await ReferenceTwin.RunAsync(fixture with
        {
            Sessions = [first with { Writes = [wrongSlice, first.Writes[1]] }]
        });
        Assert.Equal("REFUSED", range.State);
        Assert.Equal("TWIN_SLICE_INVALID", range.ReasonCode);
        Assert.Empty(range.Sessions);
    }

    [Fact]
    public void DocumentsWithNetworkEndpointsOrExecutableActionsAreOutsideTheClosedFixtureSyntax()
    {
        var document = JsonNode.Parse(File.ReadAllBytes(FixturePath))!.AsObject();
        document["host"] = "192.0.2.1";
        Assert.Null(ReferenceTwin.DecodeFixture(Encoding.UTF8.GetBytes(document.ToJsonString())));
        document.Remove("host");
        document["sessions"]![0]!["shell"] = "external";
        Assert.Null(ReferenceTwin.DecodeFixture(Encoding.UTF8.GetBytes(document.ToJsonString())));
        Assert.Null(ReferenceTwin.DecodeFixture(new byte[ReferenceTwin.MaximumFixtureBytes + 1]));
    }

    private static TwinFixtureV1 ReadFixture() => Assert.IsType<TwinFixtureV1>(
        ReferenceTwin.DecodeFixture(File.ReadAllBytes(FixturePath)));

    private static string FixturePath => Path.Combine(AppContext.BaseDirectory, "Fixtures", "reference-faults.v1.json");
}
