using System.Data.Common;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Cloud.RecoveryApi;

internal sealed record CreateRecoveryCase(string SchemaVersion, Guid CaseId, Guid OriginId, long FirstSequence,
    long LastSequence, Guid ImporterId, string RecipientKeyId, string IsolationEvidenceSha256,
    DateTimeOffset ExpiresAtUtc, string Reason)
{
    internal bool IsValid() => SchemaVersion == "2.0" && CaseId != Guid.Empty && OriginId != Guid.Empty &&
        FirstSequence > 0 && LastSequence >= FirstSequence && LastSequence - FirstSequence < 100_000 &&
        ImporterId != Guid.Empty && RecipientKeyId is { Length: > 0 and <= 64 } &&
        RecipientKeyId.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-') &&
        WireJson.IsDigest(IsolationEvidenceSha256) && ExpiresAtUtc.Offset == TimeSpan.Zero &&
        Reason is { Length: > 0 and <= 512 } && !string.IsNullOrWhiteSpace(Reason) && !Reason.Any(char.IsControl);
}

internal sealed record ApprovalRequest(string SchemaVersion, int ExpectedVersion, Guid ApprovalId);
internal sealed record RevokeRequest(string SchemaVersion, int ExpectedVersion);
internal sealed record TokenSubject(string Issuer, string Subject, string Client, string[] Scopes, Guid? Facility);
internal sealed record RecoveryPrincipal(Guid Tenant, Guid Facility, Guid Actor, string Role);

internal sealed record RecoveryCase(RecoveryPlan Plan, Guid Origin, Guid Requester, Guid Importer,
    Guid? Reviewer, Guid? ApprovalId, string State, int Version)
{
    internal bool CanRead(RecoveryPrincipal principal) => principal.Actor == Requester ||
        principal.Actor == Importer || principal.Actor == Reviewer || (principal.Role == "REVIEWER" && State == "REQUESTED");

    internal static RecoveryCase Read(DbDataReader reader) => new(
        JsonSerializer.Deserialize<RecoveryPlan>(reader.GetString(0), WireJson.Options)
            ?? throw new InvalidOperationException("Stored recovery plan missing."),
        reader.GetGuid(1), reader.GetGuid(2), reader.GetGuid(3), reader.IsDBNull(4) ? null : reader.GetGuid(4),
        reader.IsDBNull(5) ? null : reader.GetGuid(5), reader.GetString(6), reader.GetInt32(7));
}

internal sealed record RecoveryOrigin(HistoricalExportKey Key, string IsolationEvidence, bool Revoked);
internal sealed record RecoveryPreflight(RecoveryCase Case, RecoveryOrigin Origin, DateTimeOffset Now);
internal sealed record RecoveryReply(int Status, object? Payload, string? Code)
{
    internal static RecoveryReply Data(int status, object payload) => new(status, payload, null);
    internal static RecoveryReply Error(int status, string code) => new(status, null, code);
}
