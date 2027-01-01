using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;

namespace DeviceConnect.Interop;

public enum InteropHold
{
    UnsupportedRevision,
    UnapprovedMapping,
    IneligibleSource,
    UnapprovedContext,
    InvalidProvenance,
    UnapprovedObservation,
    UnapprovedUnit,
    InvalidPrecision,
    UnsupportedHl7Subject,
    InvalidHl7ControlId,
    InvalidHl7MessageTime
}

public abstract record InteropExport
{
    private InteropExport() { }

    public sealed record Ready(string ContentType, ReadOnlyMemory<byte> Payload) : InteropExport;
    public sealed record Held(InteropHold Reason) : InteropExport;
}

public static partial class CanonicalInteropExporter
{
    private static readonly ExportApproval Approval = LoadApproval();

    public static InteropExport ExportFhirR4(CanonicalCaptureV2 capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        return Validate(capture) is { } held ? new InteropExport.Held(held) : FhirCaptureExport.Build(capture, Approval);
    }

    public static InteropExport ExportHl7V251(CanonicalCaptureV2 capture, string messageControlId, DateTimeOffset messageCreatedAt)
    {
        ArgumentNullException.ThrowIfNull(capture);
        if (Validate(capture) is { } held)
            return new InteropExport.Held(held);
        if (capture.Context.Subject is not null)
            return new InteropExport.Held(InteropHold.UnsupportedHl7Subject);
        if (messageControlId is not { Length: > 0 and <= 20 } || !ControlIdPattern().IsMatch(messageControlId))
            return new InteropExport.Held(InteropHold.InvalidHl7ControlId);
        var evaluatedAt = DateTimeOffset.ParseExact(capture.Decision.EvaluatedAtUtc, WireJson.UtcFormat,
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        if (messageCreatedAt < evaluatedAt || messageCreatedAt.Ticks % TimeSpan.TicksPerMillisecond != 0)
            return new InteropExport.Held(InteropHold.InvalidHl7MessageTime);
        return Hl7CaptureExport.Build(capture, Approval, messageControlId, messageCreatedAt);
    }

    private static InteropHold? Validate(CanonicalCaptureV2 capture)
    {
        if (capture.SchemaVersion != Approval.SchemaVersion || capture.Revision != 1 || capture.ResultId == Guid.Empty)
            return InteropHold.UnsupportedRevision;
        if (capture.RecordType != Approval.RecordType || capture.Panel is not { } panel || panel.Code != Approval.PanelCode ||
            capture.Source is not { } source || source.MappingVersion != Approval.MappingVersion)
            return InteropHold.UnapprovedMapping;
        if (capture.Decision is not { Disposition: "TECHNICALLY_ELIGIBLE" } || source.Status != Approval.SourceStatus)
            return InteropHold.IneligibleSource;
        if (capture.Context is not { Identifier: { Type: "ORDER" } order } ||
            !ApprovedIdentifier(order, Approval.OrderIssuer) ||
            (capture.Context.Subject is { } subject &&
                (subject.Type != "PATIENT" || !ApprovedIdentifier(subject, Approval.SubjectIssuer))))
            return InteropHold.UnapprovedContext;
        if (!ValidProvenance(capture.Context, source, capture.Decision))
            return InteropHold.InvalidProvenance;
        return ValidateObservations(panel.Observations, Approval.Measurements);
    }

    private static bool ApprovedIdentifier(QualifiedCaptureIdentifierV2 identifier, string issuer) =>
        identifier.Issuer == issuer && identifier.Value is { Length: >= 6 and <= 70 } &&
        SyntheticIdPattern().IsMatch(identifier.Value);

    private static bool ValidProvenance(CanonicalCaptureContextV2 context, CanonicalCaptureSourceV2 source,
        CanonicalCaptureDecisionV2 decision)
    {
        if (context.ContextId == Guid.Empty || context.IssuanceId == Guid.Empty || context.Revision <= 0 ||
            !WireJson.IsLaneInteger(context.SourceRevision) || !WireJson.IsDigest(context.SourceEvidenceSha256) ||
            source.RawId == Guid.Empty || source.ReceiptId == Guid.Empty || source.ParseAttemptId == Guid.Empty ||
            source.DeviceSessionId == Guid.Empty || source.GatewayId == Guid.Empty || source.DeviceId == Guid.Empty ||
            source.AssignmentId == Guid.Empty || !WireJson.IsLaneInteger(source.AssignmentGeneration) ||
            !WireJson.IsLaneInteger(source.AcquisitionSequence) ||
            source.MessageId is not { Length: >= 1 and <= 64 } || !MessageIdPattern().IsMatch(source.MessageId) ||
            source.ParserPackageVersion is not { Length: >= 5 and <= 21 } || !PackageVersionPattern().IsMatch(source.ParserPackageVersion) ||
            !WireJson.IsDigest(source.PayloadSha256) || !WireJson.IsDigest(source.CandidateSha256) ||
            !WireJson.IsDigest(source.ProfileLockSha256) || !WireJson.IsDigest(source.ParserManifestSha256) ||
            !WireJson.IsDigest(source.ParserPackageSha256) || !WireJson.IsUtc(source.GatewayReceivedAtUtc) ||
            !WireJson.IsUtc(source.CloudReceivedAtUtc) || !WireJson.IsUtc(decision.EvaluatedAtUtc) ||
            decision.EvaluationId == Guid.Empty || decision.PolicyId == Guid.Empty || decision.PolicyVersion <= 0 ||
            decision.EvaluatorId == Guid.Empty || decision.EvidenceSha256 != source.PayloadSha256 ||
            decision.ReasonCode is not ("VERIFIED_CONTEXT_POLICY" or "TECHNICALLY_APPROVED"))
            return false;

        return (source.Mode, source.CommandId, source.DeviceAssertedCapture) switch
        {
            ("UNSOLICITED", null, { Provenance: "UNAVAILABLE", ValueUtc: null, Precision: null }) => true,
            ("ON_DEMAND", Guid command, { Provenance: "DEVICE_ASSERTED", ValueUtc: var asserted, Precision: "MILLISECOND" }) =>
                command != Guid.Empty && WireJson.IsUtc(asserted),
            _ => false
        };
    }

    private static InteropHold? ValidateObservations(CanonicalCaptureObservationV2[]? observations,
        MeasurementApproval[] mappings)
    {
        if (observations is null || observations.Length != mappings.Length)
            return InteropHold.UnapprovedObservation;
        for (var index = 0; index < MeasurementCount; index++)
        {
            var expected = mappings[index];
            var observation = observations[index];
            if (observation is null || observation.Position != expected.Position || observation.SourceField != expected.SourceField ||
                observation.Laterality != expected.Laterality || observation.Type != "DECIMAL")
                return InteropHold.UnapprovedObservation;
            if (observation.UnitOriginal is not null || observation.UnitProfileDeclared is not null)
                return InteropHold.UnapprovedUnit;
            if (observation.ValueOriginal is not { Length: >= 1 and <= 13 } || !DecimalPattern().IsMatch(observation.ValueOriginal) ||
                observation.ValueDecimal != observation.ValueOriginal || observation.DecimalScale != Scale(observation.ValueOriginal))
                return InteropHold.InvalidPrecision;
        }
        return null;
    }

    private const int MeasurementCount = 2;

    private static int Scale(string lexeme)
    {
        var point = lexeme.IndexOf('.');
        return point < 0 ? 0 : lexeme.Length - point - 1;
    }

    private static ExportApproval LoadApproval()
    {
        using var input = typeof(CanonicalInteropExporter).Assembly.GetManifestResourceStream("DeviceConnect.Interop.ReferenceApproval")
            ?? throw new InvalidOperationException("The reference capture export approval is unavailable.");
        var approval = JsonSerializer.Deserialize<ExportApproval>(input, WireJson.Options)
            ?? throw new InvalidOperationException("The reference capture export approval is empty.");
        if (approval.Measurements.Length != MeasurementCount)
            throw new InvalidOperationException("The reference capture export approval has an unsupported observation count.");
        return approval;
    }

    [GeneratedRegex(@"\ATEST-[A-Za-z0-9._-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex SyntheticIdPattern();

    [GeneratedRegex(@"\A[A-Z0-9._-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex MessageIdPattern();

    [GeneratedRegex(@"\A[A-Z0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex ControlIdPattern();

    [GeneratedRegex(@"\A2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z", RegexOptions.CultureInvariant)]
    private static partial Regex PackageVersionPattern();

    [GeneratedRegex(@"\A[0-9]{1,6}(\.[0-9]{1,6})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex DecimalPattern();
}

internal sealed record ExportApproval(string ApprovalId, string SchemaVersion, string RecordType, string MappingVersion,
    string PanelCode, string OrderIssuer, string SubjectIssuer, string SourceStatus, string FhirStatus, string Hl7Status,
    string FhirNamespace, string FhirCodeSystem, string Hl7CodeSystem, string Hl7OrderNamespace, string Hl7Sender,
    string Hl7Receiver, string Hl7ProcessingId, string ExportPanelCode, string ExportPanelDisplay, MeasurementApproval[] Measurements);

internal sealed record MeasurementApproval(int Position, string SourceField, string Laterality, string ExportCode, string Display);
