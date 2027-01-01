using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.LocalStatus;
using Grpc.Core;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

internal static class WindowsMaintenanceReadiness
{
    internal static async Task<int> PrintAsync(string assignment, bool checkpoint = false)
    {
        if (!WireJson.IsDigest(assignment))
        {
            Console.Error.WriteLine("Provide the approved signed assignment package's SHA-256.");
            return 2;
        }

        DrainEvidence evidence;
        try
        {
            using var channel = StatusPipeClient.Connect();
            var client = new StatusService.LocalStatusClient(channel);
            var request = new SnapshotRequest();
            if (checkpoint)
                request.CaptureCheckpointAssignmentSha256 = assignment;
            var status = await client.GetSnapshotAsync(request, deadline: DateTime.UtcNow.AddSeconds(5)).ResponseAsync;
            evidence = Observe(status, assignment, DateTimeOffset.UtcNow);
            if (checkpoint && evidence.Outcome == "DRAIN_OBSERVED")
                evidence = WireJson.IsDigest(status.CaptureJournalCheckpointSha256)
                    ? evidence with { JournalCheckpointSha256 = status.CaptureJournalCheckpointSha256 }
                    : evidence with { Outcome = "CAPTURE_CHECKPOINT_UNAVAILABLE" };
        }
        catch (Exception error) when (error is RpcException or IOException or UnauthorizedAccessException)
        {
            evidence = new("CAPTURE_STATUS_UNAVAILABLE");
        }

        Console.WriteLine(JsonSerializer.Serialize(evidence, WireJson.Options));
        return evidence.Outcome switch
        {
            "DRAIN_OBSERVED" => 0,
            "CAPTURE_STATUS_UNAVAILABLE" or "CAPTURE_STATUS_UNVERIFIED" or "CAPTURE_CHECKPOINT_UNAVAILABLE" => 1,
            _ => 2,
        };
    }

    internal static DrainEvidence Observe(StatusSnapshot status, string expectedAssignment, DateTimeOffset now)
    {
        if (!WireJson.IsDigest(expectedAssignment) || status.EffectiveAssignmentFingerprint != expectedAssignment ||
            status.ConfigurationState != "BOUND" ||
            !DateTimeOffset.TryParseExact(status.SampledAtUtc, "O", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var sampled) || sampled > now || sampled < now.AddSeconds(-5) ||
            !status.HasPendingRecords || !status.HasUnsettledCaptureCommands ||
            !status.HasUncertainCaptureCommands || !status.HasHeldCaptureFrames ||
            status.PendingRecords < 0 || status.UnsettledCaptureCommands < 0 ||
            status.UncertainCaptureCommands < 0 || status.HeldCaptureFrames < 0)
        {
            return new("CAPTURE_STATUS_UNVERIFIED");
        }

        var outcome = status.PendingRecords > 0 || status.UnsettledCaptureCommands > 0
            ? "CAPTURE_WORK_PENDING"
            : status.UncertainCaptureCommands > 0 || status.HeldCaptureFrames > 0
                ? "CAPTURE_REVIEW_REQUIRED"
                : status.CaptureSessionId.Length > 0 || status.AcquisitionState == "SESSION_OPEN"
                    ? "CAPTURE_SESSION_ACTIVE"
                    : status.CaptureState == "MAINTENANCE_HELD" && status.CaptureIssueCode == "CAPTURE_MAINTENANCE_HOLD"
                        ? "DRAIN_OBSERVED" : "CAPTURE_ADMISSION_UNVERIFIED";
        return new(outcome, WireJson.Utc(sampled), status.PendingRecords, status.UnsettledCaptureCommands,
            status.UncertainCaptureCommands, status.HeldCaptureFrames);
    }

    internal sealed record DrainEvidence(string Outcome, string? SampledAtUtc = null, long? PendingReceipts = null,
        long? UnsettledCommands = null, long? UncertainCommands = null, long? HeldFrames = null,
        string? JournalCheckpointSha256 = null);
}
