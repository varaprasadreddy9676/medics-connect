using System.Text.Json;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;

namespace DeviceConnect.Studio;

public sealed record StudioReferenceParserV1(string PackageId, string PackageVersion, string ManifestSha256,
    string ArchiveSha256, string MappingVersion);

public sealed record StudioReferenceFieldV1(string SourceField, int Position);

public sealed record StudioReferenceDraftV1(string SchemaVersion, string ProfileId, string Certification, string Transport,
    StudioReferenceParserV1 Parser, StudioReferenceFieldV1[] Fields);

public sealed record StudioFixtureObservationV1(int Position, string Code, string SourceField, string Laterality,
    string ValueOriginal, string ValueDecimal, int DecimalScale, string? UnitOriginal);

public sealed record StudioFixtureV1(string FixtureId, string EvidenceBase64, string EvidenceSha256, string ExpectedDisposition,
    StudioFixtureObservationV1[] ExpectedObservations);

public sealed record StudioFixtureRunV1(string FixtureId, string EvidenceSha256, string Disposition,
    StudioFixtureObservationV1[] Observations, bool MatchesExpected);

public sealed record StudioDraftPreviewV1(string SchemaVersion, string State, string ReasonCode, string? DraftSha256,
    string? DeterministicLockBase64, StudioFixtureRunV1[] Fixtures);

public static partial class ReferenceStudio
{
    public static StudioDraftPreviewV1 Preview(StudioReferenceDraftV1 draft, StudioReferenceParserV1 approvedReference,
        IReadOnlyList<StudioFixtureV1> fixtures)
    {
        if (!Valid(draft, approvedReference))
            return Held("STUDIO_DRAFT_INVALID");

        if (fixtures.Count is < 1 or > 30 || fixtures.Select(fixture => fixture?.FixtureId).Distinct().Count() != fixtures.Count)
            return Held("STUDIO_FIXTURE_SET_INVALID");

        // The draft lock is deterministic and cannot authorize installation. Approval is a separate scoped operation.
        var ordered = draft.Fields.OrderBy(field => field.Position).ToArray();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(draft with { Fields = ordered }, WireJson.Options);
        var results = new List<StudioFixtureRunV1>(fixtures.Count);
        foreach (var fixture in fixtures)
        {
            if (fixture is null || !WireJson.IsId(fixture.FixtureId) || !WireJson.IsDigest(fixture.EvidenceSha256) ||
                fixture.ExpectedObservations is not { Length: <= 2 } || fixture.ExpectedDisposition is not
                    ("REFERENCE_PARSED" or "INVALID_REFERENCE_FRAME" or "REFERENCE_SOURCE_HELD"))
                return Held("STUDIO_FIXTURE_INVALID");

            var raw = Decode(fixture.EvidenceBase64);
            if (raw is null || WireJson.Sha256(raw) != fixture.EvidenceSha256)
                return Held("STUDIO_FIXTURE_BYTES_MISMATCH");

            StudioFixtureObservationV1[] observed = [];
            string disposition;
            try
            {
                var frame = ReferenceCaptureFrameV2.Parse(raw);
                disposition = frame.SourceStatus == ReferenceCaptureFrameV2.Final ? "REFERENCE_PARSED" : "REFERENCE_SOURCE_HELD";
                if (disposition == "REFERENCE_PARSED")
                    observed = ordered.Select(field =>
                    {
                        var right = field.SourceField == "R";
                        var lexeme = right ? frame.RightLexeme : frame.LeftLexeme;
                        var value = CanonicalCaptureObservationV2.ReferenceDecimal(field.Position, field.SourceField,
                            right ? "RIGHT" : "LEFT", lexeme);
                        return new StudioFixtureObservationV1(value.Position, right ? "reference.right" : "reference.left",
                            field.SourceField, value.Laterality, value.ValueOriginal, value.ValueDecimal, value.DecimalScale, null);
                    }).ToArray();
            }
            catch (WireException)
            {
                disposition = "INVALID_REFERENCE_FRAME";
            }

            results.Add(new(fixture.FixtureId, fixture.EvidenceSha256, disposition, observed,
                disposition == fixture.ExpectedDisposition && observed.SequenceEqual(fixture.ExpectedObservations)));
        }

        var matches = results.All(result => result.MatchesExpected);
        return new("1.0", "DRAFT_ONLY", matches ? "FIXTURES_MATCH" : "FIXTURES_DIFFER",
            WireJson.Sha256(bytes), Convert.ToBase64String(bytes), results.ToArray());
    }

    private static StudioDraftPreviewV1 Held(string code) => new("1.0", "HELD", code, null, null, []);

    private static bool Valid(StudioReferenceDraftV1 draft, StudioReferenceParserV1 approved) =>
        draft is { SchemaVersion: "1.0", Certification: "SIMULATOR_ONLY", Transport: "TCP_LOOPBACK", Fields: [var first, var second] } &&
        draft.ProfileId is { Length: <= 80 } && ProfileName().IsMatch(draft.ProfileId) &&
        approved is { PackageId: "dc.parser.sim-capture", PackageVersion: "2.0.0", MappingVersion: "2.0.0" } &&
        WireJson.IsDigest(approved.ManifestSha256) && WireJson.IsDigest(approved.ArchiveSha256) && draft.Parser == approved &&
        first is { SourceField: "R" or "L", Position: 1 or 2 } &&
        second is { SourceField: "R" or "L", Position: 1 or 2 } &&
        first.Position != second.Position && first.SourceField != second.SourceField;

    internal static byte[]? Decode(string? content)
    {
        if (content is not { Length: >= 4 and <= 5464 })
            return null;
        Span<byte> buffer = stackalloc byte[ReferenceCaptureFrameV2.MaximumBytes];
        return Convert.TryFromBase64String(content, buffer, out var size) && size > 0 &&
            Convert.ToBase64String(buffer[..size]) == content ? buffer[..size].ToArray() : null;
    }

    [GeneratedRegex(@"\Adc\.profile\.[a-z0-9][a-z0-9.-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProfileName();
}
