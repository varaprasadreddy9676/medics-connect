using System.Globalization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Core;

public sealed record LaneIdentity(
    Guid TenantId,
    Guid GatewayId,
    Guid AssignmentId,
    long Generation,
    Guid DeviceId,
    string ProfileLockSha256)
{
    internal string JournalBinding()
    {
        if (TenantId == Guid.Empty || GatewayId == Guid.Empty || AssignmentId == Guid.Empty ||
            DeviceId == Guid.Empty || Generation <= 0 ||
            !WireJson.IsDigest(ProfileLockSha256))
        {
            throw new ArgumentException("The journal assignment is invalid.");
        }

        return FormattableString.Invariant(
            $"dc-journal-v1|{TenantId:D}|{GatewayId:D}|{AssignmentId:D}|{Generation}|{DeviceId:D}|{ProfileLockSha256}");
    }

    public string GenerationText => Generation.ToString(CultureInfo.InvariantCulture);
}

public sealed record CaptureResult(Guid? RawId, long? Sequence, string Reply, string? ErrorCode)
{
    public bool ExactReplay { get; init; }
}

public sealed record JournalStatus(
    long PendingCount,
    long PendingBytes,
    long? OldestPendingAgeSeconds,
    long AvailableSpoolBytes,
    string? LastReceiptAtUtc,
    string? LastErrorCode)
{
    public CaptureJournalAttention? CaptureAttention { get; init; }
}

public sealed record CaptureJournalAttention(long UnsettledCommands, long UncertainCommands, long HeldFrames);
