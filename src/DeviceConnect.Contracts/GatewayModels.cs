using System.Text.RegularExpressions;

namespace DeviceConnect.Contracts;

public sealed record ActiveAssignment(
    string AssignmentId, string Generation, string GatewayId, string DeviceId,
    string ProfileLockSha256, string ExpectedSequence);

public sealed partial record GatewayHeartbeat(
    string GatewayId, string AgentVersion, string ObservedAtUtc, long TotalPendingRecords,
    long PendingBytes, long? OldestPendingAgeSeconds, long AvailableSpoolBytes,
    AssignmentHeartbeat[] Assignments)
{
    public bool IsValid() =>
        WireJson.IsId(GatewayId) && AgentVersion is { Length: > 0 and <= 64 } &&
        VersionLabel().IsMatch(AgentVersion) && WireJson.IsUtc(ObservedAtUtc) &&
        TotalPendingRecords >= 0 && PendingBytes >= 0 && OldestPendingAgeSeconds is null or >= 0 &&
        AvailableSpoolBytes >= 0 && Assignments is { Length: <= 100 } &&
        Assignments.All(sample => sample is not null && sample.IsValid()) &&
        Assignments.Select(sample => (sample.AssignmentId, sample.Generation)).Distinct().Count() == Assignments.Length;

    [GeneratedRegex(@"\A[A-Za-z0-9.+_-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex VersionLabel();
}

public sealed partial record AssignmentHeartbeat(
    string AssignmentId, string Generation, string ConnectionState, long PendingCount,
    string? LastReceiptAtUtc, string? LastErrorCode)
{
    internal bool IsValid() =>
        WireJson.IsId(AssignmentId) && WireJson.IsLaneInteger(Generation) &&
        ConnectionState is "CONNECTED" or "DISCONNECTED" or "UNKNOWN" &&
        PendingCount >= 0 && (LastReceiptAtUtc is null || WireJson.IsUtc(LastReceiptAtUtc)) &&
        (LastErrorCode is null || ErrorCode().IsMatch(LastErrorCode));

    [GeneratedRegex(@"\A[A-Z][A-Z0-9_]{0,47}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCode();
}
