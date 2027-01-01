using System.Text.RegularExpressions;
using DeviceConnect.Contracts;

namespace DeviceConnect.Delivery.Core;

public sealed record EligibleResultV1(
    string SchemaVersion,
    string ResultId,
    int Revision,
    string TechnicalStatus,
    string SourceStatus,
    VerifiedResultContextV1 Context,
    ResultObservationV1[] Observations,
    ResultProvenanceV1 Provenance)
{
    public bool Matches(EventData expected) =>
        SchemaVersion == "1.0" && WireJson.IsId(ResultId) && ResultId == expected.ResultId &&
        Revision > 0 && Revision == expected.Revision && TechnicalStatus == "ELIGIBLE" && SourceStatus == "not-supplied" &&
        Context is not null && Context.IsValid() && Provenance is not null && Provenance.IsValid() &&
        Observations is { Length: 2 } &&
        ((Observations[0]?.Matches("right", "R") == true && Observations[1]?.Matches("left", "L") == true) ||
         (Observations[0]?.Matches("left", "L") == true && Observations[1]?.Matches("right", "R") == true));
}

public sealed partial record VerifiedResultContextV1(
    string ContextId,
    int ContextVersion,
    string System,
    string Value,
    string Match)
{
    internal bool IsValid() => WireJson.IsId(ContextId) && ContextVersion > 0 && System == "urn:dc:demo:order" &&
        Match == "EXACT_VERIFIED" && Value is not null && Identifier().IsMatch(Value);

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();
}

public sealed partial record ResultObservationV1(
    string Code,
    string Laterality,
    string SourceField,
    string ValueOriginal,
    string ValueDecimal,
    string? UnitOriginal,
    string UnitProfileDeclared)
{
    internal bool Matches(string side, string field) => Code == $"iop.{side}" && Laterality == side &&
        SourceField == field && UnitOriginal is null && UnitProfileDeclared == "mmHg" &&
        ValueOriginal is not null && ValueDecimal == ValueOriginal && DecimalLexeme().IsMatch(ValueOriginal);

    [GeneratedRegex(@"\A[0-9]{1,6}(\.[0-9]{1,6})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex DecimalLexeme();
}

public sealed record ResultProvenanceV1(
    string RawId,
    string ReceiptId,
    string ProfileLockSha256,
    string ParserPackageSha256,
    string MappingVersion,
    string? SourceObservedAt,
    string TimeQuality,
    string GatewayReceivedAtUtc,
    string CloudReceivedAtUtc,
    string GatewayId,
    string DeviceId,
    string ParseAttemptId,
    string TechnicalApprovalId,
    string TechnicalApprovedAtUtc,
    string RawPayloadSha256)
{
    internal bool IsValid() => WireJson.IsId(RawId) && WireJson.IsId(ReceiptId) && WireJson.IsId(GatewayId) &&
        WireJson.IsId(DeviceId) && WireJson.IsId(ParseAttemptId) && WireJson.IsId(TechnicalApprovalId) &&
        WireJson.IsDigest(ProfileLockSha256) && WireJson.IsDigest(ParserPackageSha256) &&
        WireJson.IsDigest(RawPayloadSha256) && MappingVersion == "1.0.0" &&
        SourceObservedAt is null && TimeQuality == "device-time-not-provided" &&
        WireJson.IsUtc(GatewayReceivedAtUtc) && WireJson.IsUtc(CloudReceivedAtUtc) && WireJson.IsUtc(TechnicalApprovedAtUtc);
}
