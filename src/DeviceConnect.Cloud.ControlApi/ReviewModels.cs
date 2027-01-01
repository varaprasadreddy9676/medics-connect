using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;

internal sealed record Identifier(string System, string Value)
{
    public bool IsValid() => System is { Length: > 0 and <= 256 } && Uri.TryCreate(System, UriKind.Absolute, out _) &&
        Value is { Length: > 0 and <= 128 } && Value.Any(c => !char.IsWhiteSpace(c)) && !Value.Any(char.IsControl);
}

internal sealed record ContextRequest(string SchemaVersion, string FacilityId, Identifier Identifier,
    Identifier? SubjectRef, string SourceVersion, string State)
{
    public bool IsValid() => SchemaVersion == "1.0" && WireJson.IsId(FacilityId) &&
        Identifier is { System: "urn:dc:demo:order" } && Identifier.IsValid() && SubjectRef is null &&
        WireJson.IsLaneInteger(SourceVersion) && State is "ACTIVE" or "CANCELLED";
}

internal sealed record ApproveRequest(string SchemaVersion, int ExpectedVersion, string ContextId, int ContextVersion,
    string Reason)
{
    public bool IsValid() => SchemaVersion == "1.0" && ExpectedVersion > 0 && ContextVersion > 0 &&
        WireJson.IsId(ContextId) && Inputs.IsReason(Reason);
}

internal sealed record RejectRequest(string SchemaVersion, int ExpectedVersion, string Reason)
{
    public bool IsValid() => SchemaVersion == "1.0" && ExpectedVersion > 0 && Inputs.IsReason(Reason);
}

internal sealed record ConsumerReceiptRequest(string SchemaVersion, string EventId, string ResultId, int Revision,
    string ReceiptId, string Outcome, string? ExternalCommitRef, string CommittedAtUtc)
{
    public bool IsValid() => SchemaVersion == "1.0" && WireJson.IsId(EventId) && WireJson.IsId(ResultId) &&
        WireJson.IsId(ReceiptId) && Revision == 1 && WireJson.IsUtc(CommittedAtUtc) &&
        Outcome is "APPLICATION_CONFIRMED" or "APPLICATION_REJECTED" or "UNCERTAIN" &&
        (ExternalCommitRef is null ? Outcome != "APPLICATION_CONFIRMED" : Inputs.IsOpaque(ExternalCommitRef));
}

internal sealed record TokenActor(string Issuer, string Subject, string[] Scopes, Guid? Facility);
internal sealed record Principal(Guid Tenant, Guid Facility, Guid Actor, string Kind, string[] Scopes, Guid? Destination);

internal readonly record struct Reply(int Status, JsonElement? Payload, string? Code, byte[]? ExactBody = null)
{
    public static Reply Error(int status, string code) => new(status, null, code);
    public static Reply Body<T>(int status, T body) => new(status, JsonSerializer.SerializeToElement(body, WireJson.Options), null);
}
internal static partial class Inputs
{
    public static bool IsReason(string? value) =>
        value is { Length: > 0 and <= 512 } && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);

    public static bool IsOpaque(string? value) => value is not null && Opaque().IsMatch(value);

    public static long Number(string value) => long.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture);

    [GeneratedRegex(@"\A[A-Za-z0-9._:-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Opaque();
}

internal sealed record ReprocessRequest(string SchemaVersion, int ExpectedVersion, string Reason, string ProfileLockSha256)
{
    public bool IsValid() => SchemaVersion == "1.0" && ExpectedVersion > 0 &&
        Inputs.IsReason(Reason) && WireJson.IsDigest(ProfileLockSha256);
}
