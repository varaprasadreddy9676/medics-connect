using System.Text.Json;
using System.Text.Json.Serialization;

namespace DeviceConnect.Contracts;

public sealed record CanonicalCaptureV2(string SchemaVersion, Guid ResultId, int Revision, string RecordType,
    CanonicalCaptureContextV2 Context, CanonicalCapturePanelV2 Panel, CanonicalCaptureSourceV2 Source,
    CanonicalCaptureDecisionV2 Decision,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CanonicalCaptureCorrectionV2? Correction = null);

public sealed record CanonicalCaptureCorrectionV2(Guid AssertionId, string AssertionSha256, Guid RouteId,
    Guid DestinationId, Guid PredecessorEventId, Guid PredecessorResultId, int PredecessorRevision,
    string PredecessorRepresentationSha256, Guid PredecessorHandoffId, Guid PredecessorApplicationReceiptId,
    Guid PredecessorCloudAcceptanceId, string PredecessorApplicationEvidenceSha256)
{
    public bool IsValidFor(Guid resultId, Guid destinationId) =>
        AssertionId != Guid.Empty && WireJson.IsDigest(AssertionSha256) && RouteId != Guid.Empty &&
        DestinationId != Guid.Empty && DestinationId == destinationId && PredecessorEventId != Guid.Empty &&
        PredecessorResultId != Guid.Empty && PredecessorResultId == resultId && PredecessorRevision == 1 &&
        WireJson.IsDigest(PredecessorRepresentationSha256) && PredecessorHandoffId != Guid.Empty &&
        PredecessorApplicationReceiptId != Guid.Empty && PredecessorCloudAcceptanceId != Guid.Empty &&
        WireJson.IsDigest(PredecessorApplicationEvidenceSha256);
}

public sealed record QualifiedCaptureIdentifierV2(string Issuer, string Type, string Value);

public sealed record CanonicalCaptureContextV2(Guid ContextId, Guid IssuanceId, int Revision, string SourceRevision,
    string SourceEvidenceSha256, QualifiedCaptureIdentifierV2 Identifier, QualifiedCaptureIdentifierV2? Subject);

public sealed record CanonicalCapturePanelV2(string Code, CanonicalCaptureObservationV2[] Observations);

public sealed record CanonicalCaptureObservationV2(int Position, string SourceField, string Laterality, string Type,
    string ValueOriginal, string ValueDecimal, int DecimalScale, string? UnitOriginal, string? UnitProfileDeclared)
{
    public static CanonicalCaptureObservationV2 ReferenceDecimal(int position, string field, string laterality, string lexeme)
    {
        var point = lexeme.IndexOf('.');
        return new(position, field, laterality, "DECIMAL", lexeme, lexeme,
            point < 0 ? 0 : lexeme.Length - point - 1, null, null);
    }
}

public sealed record CanonicalCaptureSourceV2(Guid RawId, Guid ReceiptId, string MessageId, string Status, string Mode,
    Guid? CommandId, Guid DeviceSessionId, Guid GatewayId, Guid DeviceId, Guid AssignmentId, string AssignmentGeneration,
    string AcquisitionSequence, string PayloadSha256, string ProfileLockSha256, Guid ParseAttemptId,
    string ParserPackageVersion, string ParserManifestSha256, string ParserPackageSha256, string MappingVersion,
    string CandidateSha256, CanonicalCaptureTimestampV2 DeviceAssertedCapture,
    string GatewayReceivedAtUtc, string CloudReceivedAtUtc);

public sealed record CanonicalCaptureTimestampV2(string Provenance, string? ValueUtc, string? Precision);

public sealed record CanonicalCaptureDecisionV2(string Disposition, Guid EvaluationId, string EvidenceSha256,
    Guid PolicyId, int PolicyVersion, Guid EvaluatorId, string ReasonCode, string EvaluatedAtUtc);

public sealed record CanonicalCaptureEventV2(string SchemaVersion, Guid EventId, Guid DestinationId, string Cursor,
    string EventType, Guid ResultId, int Revision, string RepresentationSha256, string ResourcePath, string CreatedAtUtc)
{
    public const string EligibleEventType = "CAPTURE_RESULT_ELIGIBLE";
    public const string CorrectedEventType = "CAPTURE_RESULT_CORRECTED";
    public const string CorrectedDisposition = "TECHNICALLY_CORRECTED";
    public const int MaxRepresentationBytes = 65_536;

    public static string TypeForRevision(int revision) => revision switch
    {
        1 => EligibleEventType,
        2 => CorrectedEventType,
        _ => throw new ArgumentOutOfRangeException(nameof(revision))
    };

    public static string PathFor(Guid resultId, int revision) =>
        FormattableString.Invariant($"/api/v2/results/{resultId:D}/revisions/{revision}");

    public bool IsEligibleFor(Guid expectedDestination) =>
        Revision == 1 && EventType == EligibleEventType && HasExactResource(expectedDestination);

    public bool IsDeliverableFor(Guid expectedDestination) =>
        IsEligibleFor(expectedDestination) ||
        (Revision == 2 && EventType == CorrectedEventType && HasExactResource(expectedDestination));

    private bool HasExactResource(Guid expectedDestination) =>
        SchemaVersion == "2.0" && EventId != Guid.Empty && ResultId != Guid.Empty && DestinationId == expectedDestination &&
        WireJson.IsUtc(CreatedAtUtc) && WireJson.IsDigest(RepresentationSha256) && ResourcePath == PathFor(ResultId, Revision);

    public CanonicalCaptureV2? ReadEligibleRepresentation(byte[]? body) => Revision == 1 && EventType == EligibleEventType
        ? ReadDeliverableRepresentation(body) : null;

    public CanonicalCaptureV2? ReadDeliverableRepresentation(byte[]? body)
    {
        if (body is not { Length: >= 1 and <= MaxRepresentationBytes } || WireJson.Sha256(body) != RepresentationSha256)
            return null;

        var capture = JsonSerializer.Deserialize<CanonicalCaptureV2>(body, WireJson.Options);
        if (capture is not { SchemaVersion: "2.0", Context: not null, Panel: not null, Source: not null,
            RecordType: "SYNTHETIC_CAPTURE", Decision: not null } || capture.ResultId != ResultId || capture.Revision != Revision)
            return null;

        return (EventType, Revision) switch
        {
            (EligibleEventType, 1) when capture is { Correction: null, Decision.Disposition: "TECHNICALLY_ELIGIBLE" } => capture,
            (CorrectedEventType, 2) when capture is { Decision.Disposition: CorrectedDisposition,
                Source: { Status: "CORRECTED", Mode: "UNSOLICITED", CommandId: null }, Correction: { } correction } &&
                correction.IsValidFor(ResultId, DestinationId) && correction.PredecessorEventId != EventId => capture,
            _ => null
        };
    }
}

public sealed record CanonicalCaptureFeedV2(string SchemaVersion, CanonicalCaptureEventV2[] Items, string NextCursor,
    bool HasMore);
