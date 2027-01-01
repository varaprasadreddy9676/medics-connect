using System.Diagnostics;
using System.Globalization;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Capture;

public sealed class SyntheticCaptureSession
{
    private static readonly TimeSpan IdleWindow = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan WireTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan ExecutionTimeout = TimeSpan.FromSeconds(5);
    private readonly Stream device;
    private readonly Guid deviceId;
    private readonly Guid sessionId;
    private readonly TimeProvider clock;
    private readonly Func<ReferenceCaptureFrameV2, bool> authorizeUnsolicited;
    private readonly CaptureLineReader reader;
    private readonly SemaphoreSlim operation = new(1, 1);
    private bool peerVerified;

    public SyntheticCaptureSession(
        Stream stream, Guid configuredDeviceId, Guid verifiedSessionId, TimeProvider clock,
        Func<ReferenceCaptureFrameV2, bool>? authorizeUnsolicited = null)
    {
        if (configuredDeviceId == Guid.Empty || verifiedSessionId == Guid.Empty || !stream.CanRead || !stream.CanWrite)
        {
            throw new ArgumentException("The reference capture link requires a configured device and exclusive duplex session.");
        }

        device = stream;
        deviceId = configuredDeviceId;
        sessionId = verifiedSessionId;
        this.clock = clock;
        this.authorizeUnsolicited = authorizeUnsolicited ?? (_ => false);
        reader = new CaptureLineReader(stream);
    }

    public async Task VerifyPeerAsync(Func<bool> permitActive, CancellationToken cancellationToken)
    {
        await operation.WaitAsync(cancellationToken);
        try
        {
            if (!permitActive() || peerVerified)
            {
                throw new IOException("The synthetic identity exchange requires an active ownership permit and a fresh stream.");
            }

            var challenge = Guid.NewGuid();
            await SendAsync(ReferenceCaptureLinkV2.Hello(sessionId, challenge), cancellationToken);
            var reply = await reader.ReadAsync(WireTimeout, cancellationToken);
            if (reply is not { Bytes: { } bytes, Issue: null } ||
                !bytes.AsSpan().SequenceEqual(ReferenceCaptureLinkV2.Peer(sessionId, deviceId, challenge)) || !permitActive())
            {
                throw new IOException("The synthetic device identity or session was not confirmed.");
            }

            peerVerified = true;
        }
        finally
        {
            operation.Release();
        }
    }

    public async Task<CaptureRunResult> AcquireAsync(
        SignedCaptureV2 verified, SyntheticCaptureJournal journal, Func<bool> permitActive, Func<bool> permitReceive,
        Func<Guid, bool> permitAck, Func<Guid, CancellationToken, Task<int?>> confirmExecutingWithCloud, CancellationToken cancellationToken)
    {
        await operation.WaitAsync(cancellationToken);
        try
        {
            if (!peerVerified || !MatchesAuthorization(verified, journal.Lane, out var deadline) ||
                clock.GetUtcNow() >= deadline || !permitActive() || !permitReceive())
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Rejected, "CAPTURE_SESSION_OR_AUTHORITY_REFUSED");
            }

            var local = journal.Begin(verified);
            if (local.Existing is not null)
            {
                return local.Existing;
            }

            using var bounded = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var remaining = deadline - clock.GetUtcNow();
            bounded.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
            int? version;
            try
            {
                version = await confirmExecutingWithCloud(local.ExecutingEventId, bounded.Token);
                if (version is not > 0 || !journal.ConfirmExecuting(verified.CommandId, version.Value) ||
                    !permitActive() || !permitReceive() || clock.GetUtcNow() >= deadline)
                {
                    return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_EXECUTION_CONFIRMATION_UNAVAILABLE",
                        ExecutionVersion: version);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_EXECUTION_CONFIRMATION_TIMED_OUT");
            }
            catch (Exception error) when (error is IOException or HttpRequestException or SqliteException or UnauthorizedAccessException)
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_EXECUTION_CONFIRMATION_UNAVAILABLE");
            }

            var expected = ReferenceAcquireV2.From(verified);
            try
            {
                await SendAsync(expected.Encode(), bounded.Token);
                var start = Stopwatch.GetTimestamp();
                for (var observed = 0; observed < 16 && permitReceive(); observed++)
                {
                    var left = ExecutionTimeout - Stopwatch.GetElapsedTime(start);
                    if (left <= TimeSpan.Zero || clock.GetUtcNow() >= deadline)
                    {
                        break;
                    }

                    var received = await reader.ReadAsync(left, bounded.Token);
                    if (received.Closed)
                    {
                        peerVerified = false;
                    }

                    if (received.Bytes is null)
                    {
                        break;
                    }

                    var result = await RecordFrameAsync(journal, received, expected, permitReceive, permitAck, bounded.Token);
                    if (result.Pending?.CommandId == verified.CommandId)
                    {
                        return result with { ExecutionVersion = version };
                    }

                    if (received.Closed)
                    {
                        break;
                    }
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_OUTCOME_UNKNOWN", ExecutionVersion: version);
            }
            catch (Exception error) when (error is IOException or SqliteException or UnauthorizedAccessException)
            {
                peerVerified = false;
                return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_OUTCOME_UNKNOWN", ExecutionVersion: version);
            }

            return new CaptureRunResult(CaptureExecutionDisposition.Uncertain, "CAPTURE_OUTCOME_UNKNOWN", ExecutionVersion: version);
        }
        finally
        {
            operation.Release();
        }
    }

    public async Task<CaptureRunResult> ReceiveIdleAsync(SyntheticCaptureJournal journal, Func<bool> permitReceive,
        Func<Guid, bool> permitAck, CancellationToken cancellationToken)
    {
        await operation.WaitAsync(cancellationToken);
        try
        {
            if (!peerVerified || journal.Lane.DeviceId != deviceId || !permitReceive())
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Rejected, "CAPTURE_RECEIVE_REFUSED");
            }

            var received = await reader.ReadAsync(IdleWindow, cancellationToken);
            if (received.Closed)
            {
                peerVerified = false;
            }

            return await RecordFrameAsync(journal, received, null, permitReceive, permitAck, cancellationToken);
        }
        finally
        {
            operation.Release();
        }
    }

    private async Task<CaptureRunResult> RecordFrameAsync(
        SyntheticCaptureJournal journal, CaptureWireRead wire, ReferenceAcquireV2? expected,
        Func<bool> permitReceive, Func<Guid, bool> permitAck, CancellationToken cancellationToken)
    {
        if (wire.Bytes is not { } bytes)
        {
            return new CaptureRunResult(CaptureExecutionDisposition.Idle, wire.Closed ? "CAPTURE_PEER_DISCONNECTED" : "CAPTURE_NO_FRAME");
        }

        if (!permitReceive())
        {
            return new CaptureRunResult(CaptureExecutionDisposition.Rejected, "CAPTURE_RECEIVE_REFUSED");
        }

        CaptureRunResult Hold(string reason)
        {
            var recorded = journal.Hold(bytes, sessionId, reason);
            return new CaptureRunResult(CaptureExecutionDisposition.Held, recorded ? reason : "CAPTURE_JOURNAL_STORAGE_UNAVAILABLE");
        }

        if (wire.Issue is not null)
        {
            return Hold(wire.Issue);
        }

        ReferenceCaptureFrameV2 frame;
        try
        {
            frame = ReferenceCaptureFrameV2.Parse(bytes);
        }
        catch (WireException)
        {
            return Hold("INVALID_CAPTURE_FRAME");
        }

        if (frame.DeviceSessionId != sessionId)
        {
            return Hold("CAPTURE_OTHER_DEVICE_SESSION");
        }

        if (journal.FindReplay(frame, bytes) is { } replay)
        {
            return await AckAsync(frame, new CaptureRunResult(CaptureExecutionDisposition.AlreadyDurable,
                "CAPTURE_ALREADY_DURABLE", replay), permitAck, cancellationToken);
        }

        var approved = frame.Mode == ReferenceCaptureFrameV2.Unsolicited
            ? authorizeUnsolicited(frame)
            : expected?.Matches(frame) == true &&
                DateTimeOffset.TryParseExact(expected.DeadlineUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var expiry) && clock.GetUtcNow() < expiry;
        if (!approved)
        {
            return Hold(frame.Mode == ReferenceCaptureFrameV2.Unsolicited
                ? "CAPTURE_UNSOLICITED_CONTEXT_UNVERIFIED" : "CAPTURE_ORIGINAL_BINDING_MISMATCH");
        }

        if (!permitReceive())
        {
            return new CaptureRunResult(CaptureExecutionDisposition.Rejected, "CAPTURE_RECEIVE_REFUSED");
        }

        var captured = journal.Capture(frame, bytes, clock.GetUtcNow());
        return captured.Pending is null ? Hold(captured.Code) : await AckAsync(frame, captured, permitAck, cancellationToken);
    }

    private async Task<CaptureRunResult> AckAsync(ReferenceCaptureFrameV2 frame, CaptureRunResult result,
        Func<Guid, bool> permitAck, CancellationToken cancellationToken)
    {
        var rawId = Guid.Parse(result.Pending!.Evidence.RawId);
        if (permitAck(rawId))
        {
            try
            {
                await SendAsync(ReferenceCaptureLinkV2.Ack(frame.SourceMessageId, rawId), cancellationToken);
            }
            catch (Exception error) when (error is IOException or OperationCanceledException)
            {
                peerVerified = false;
                return result with { Code = "CAPTURE_DURABLE_ACK_UNCERTAIN" };
            }
        }

        return result;
    }

    private bool MatchesAuthorization(SignedCaptureV2 command, LaneIdentity lane, out DateTimeOffset deadline)
    {
        deadline = default;
        return command.SchemaVersion == "2.0" && command.Capability == CaptureV2.ReferenceAcquire &&
            command.TenantId == lane.TenantId && command.FacilityId != Guid.Empty && command.GatewayId == lane.GatewayId &&
            command.DeviceId == deviceId && command.DeviceId == lane.DeviceId && command.AssignmentId == lane.AssignmentId &&
            command.Generation == lane.Generation.ToString(CultureInfo.InvariantCulture) &&
            command.ProfileLockSha256 == lane.ProfileLockSha256 && command.DeviceSessionId == sessionId &&
            command.CommandId != Guid.Empty && command.ContextId != Guid.Empty && command.IssuanceId != Guid.Empty &&
            command.ContextVersion > 0 && WireJson.IsDigest(command.CorrelationSha256) &&
            DateTimeOffset.TryParseExact(command.IssuedAtUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var issued) &&
            DateTimeOffset.TryParseExact(command.RequestedDeadlineUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out deadline) &&
            clock.GetUtcNow() >= issued && deadline > issued && deadline - issued <= TimeSpan.FromMinutes(5);
    }

    private async Task SendAsync(byte[] bytes, CancellationToken cancellationToken)
    {
        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        bounded.CancelAfter(WireTimeout);
        try
        {
            await device.WriteAsync(bytes, bounded.Token);
            await device.FlushAsync(bounded.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("Synthetic capture link timed out.");
        }
    }
}
