using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Simulator;

internal static class CaptureV2Sizing
{
    private const int SimulatorLimit = 4_096;

    internal static CaptureSpoolLimits? ParseLimits(string[] args)
    {
        if (args.Length == 0)
            return CaptureSpoolLimits.Default;
        if (args is not [var cap, var reserve] ||
            !long.TryParse(cap, NumberStyles.None, CultureInfo.InvariantCulture, out var max) ||
            !long.TryParse(reserve, NumberStyles.None, CultureInfo.InvariantCulture, out var minimum))
            return null;

        var limits = new CaptureSpoolLimits(max, minimum);
        return limits.IsValid() ? limits : null;
    }

    internal static async Task<int> RunAsync(Options options, CaptureSpoolLimits limits, int? retentionHours)
    {
        var total = options.BatchSize * options.Batches;
        if (total > SimulatorLimit)
        {
            Console.Error.WriteLine($"V2 spool sizing accepts at most {SimulatorLimit} synthetic commands per run.");
            return 2;
        }

        if (options.ArtifactAllowanceBytes != 0)
        {
            Console.Error.WriteLine("The V2 capture journal probe requires zero artifact reserve. Size artifact storage separately.");
            return 2;
        }

        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var cancellation = deadline.Token;
        var scratch = Directory.CreateTempSubdirectory("dc-v2-spool-probe-");
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var path = Path.Combine(scratch.FullName, "capture-v2.sqlite");
            var volume = new DriveInfo(Path.GetPathRoot(path)!);
            var lane = new LaneIdentity(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, Guid.NewGuid(),
                WireJson.Sha256("synthetic-capture-v2-sizing-profile"u8));
            var sessionId = Guid.NewGuid();
            var facilityId = Guid.NewGuid();
            var clock = new FixtureClock(DateTimeOffset.UtcNow);
            var simulator = new SyntheticCaptureDevice(lane.DeviceId, clock);
            await using var link = await Loopback.ConnectAsync(simulator, cancellation);
            var session = new SyntheticCaptureSession(link.Stream, lane.DeviceId, sessionId, clock);
            await session.VerifyPeerAsync(() => true, cancellation);

            var samples = new List<Sample>(options.Batches);
            long pendingBytes = 0;
            long priorStorage = 0;
            long maxCharge = 0;
            long observedFiles = 0;
            SignedCaptureV2? firstCommand = null;
            PendingCaptureEvidence? firstEvidence = null;
            using (var journal = new SyntheticCaptureJournal(path, lane, key, limits.MaximumStoredBytes, limits.MinimumFreeBytes))
            {
                if (journal.GetStatus().AvailableSpoolBytes != limits.MaximumStoredBytes)
                    throw new InvalidDataException("The test disk cannot measure the selected V2 journal limit.");

                for (var index = 1; index <= total; index++)
                {
                    var command = NewCommand();
                    Guid ack = default;
                    var capture = await session.AcquireAsync(command, journal, () => true, () => true,
                        rawId => (ack = rawId) != Guid.Empty, (_, _) => Task.FromResult<int?>(1), cancellation);
                    if (capture is not { State: CaptureExecutionDisposition.Durable, Code: "CAPTURE_FRAME_DURABLE", Pending: { } pending } ||
                        pending.CommandId != command.CommandId || pending.Evidence.RawId != ack.ToString("D") ||
                        pending.Evidence.Sequence != index.ToString(CultureInfo.InvariantCulture))
                        throw new InvalidDataException("The V2 journal did not durably acknowledge the expected synthetic capture.");

                    if (index == 1)
                    {
                        firstCommand = command;
                        firstEvidence = pending;
                    }

                    pendingBytes += pending.Evidence.ByteLength;
                    var status = journal.GetStatus();
                    ValidatePending(status, index, pendingBytes);
                    if (volume.AvailableFreeSpace < limits.MaximumStoredBytes + limits.MinimumFreeBytes)
                        throw new InvalidDataException("Free disk space fell below the reserve required to measure the logical limit.");
                    var used = limits.MaximumStoredBytes - status.AvailableSpoolBytes;
                    if (used <= priorStorage)
                        throw new InvalidDataException("The V2 charged storage did not increase after a new command and capture.");
                    maxCharge = Math.Max(maxCharge, used - priorStorage);
                    priorStorage = used;
                    observedFiles = Math.Max(observedFiles, Length(path) + Length(path + "-wal") + Length(path + "-shm"));
                    if (index % options.BatchSize == 0)
                        samples.Add(new Sample(index, pendingBytes, used, observedFiles));
                }
            }

            using (var reopened = new SyntheticCaptureJournal(path, lane, key, maxStoredBytes: priorStorage, minimumFreeBytes: limits.MinimumFreeBytes))
            {
                ValidatePending(reopened.GetStatus(), total, pendingBytes);
                if (reopened.ReadPending() != firstEvidence || firstCommand is null)
                    throw new InvalidDataException("The original V2 capture identity or evidence changed after reopen.");
                var duplicate = await session.AcquireAsync(firstCommand, reopened, () => true, () => true, _ => true,
                    (_, _) => throw new InvalidDataException("Replaying durable evidence contacted the execution authority."), cancellation);
                var refused = await session.AcquireAsync(NewCommand(), reopened, () => true, () => true, _ => true,
                    (_, _) => throw new InvalidDataException("A full journal started another execution."), cancellation);
                if (duplicate is not { State: CaptureExecutionDisposition.AlreadyDurable } || duplicate.Pending != firstEvidence ||
                    refused is not { State: CaptureExecutionDisposition.Held, Code: "CAPTURE_JOURNAL_STORAGE_UNAVAILABLE" } ||
                    simulator.Executions != total)
                    throw new InvalidDataException("The V2 journal failed the exact replay or full journal check.");
                ValidatePending(reopened.GetStatus(), total, pendingBytes);
            }

            using (var settling = new SyntheticCaptureJournal(path, lane, key, limits.MaximumStoredBytes, limits.MinimumFreeBytes))
            {
                for (var index = 0; index < total; index++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var next = settling.ReadPending() ?? throw new InvalidDataException("A pending V2 capture was lost before settlement.");
                    var commandId = next.CommandId ?? throw new InvalidDataException("The expected on-demand command is absent.");
                    var evidence = next.Evidence;
                    var receipt = new CaptureEvidenceReceiptV2("2.0", Guid.NewGuid().ToString("D"), commandId.ToString("D"),
                        evidence.RawId, evidence.AssignmentId, evidence.Generation, evidence.Sequence, "DURABLE_RECEIVED",
                        evidence.PayloadSha256, evidence.ByteLength, evidence.ProfileLockSha256, WireJson.Utc(clock.GetUtcNow()));
                    if (!settling.RecordReceipt(receipt) || !settling.RecordCompletion(commandId))
                        throw new InvalidDataException("The exact synthetic capture receipt or completion was refused.");
                    if ((index + 1) % options.BatchSize == 0)
                        observedFiles = Math.Max(observedFiles, Length(path) + Length(path + "-wal") + Length(path + "-shm"));
                }
            }

            using (var retained = new SyntheticCaptureJournal(path, lane, key, limits.MaximumStoredBytes, limits.MinimumFreeBytes))
            {
                var status = retained.GetStatus();
                if (volume.AvailableFreeSpace < limits.MaximumStoredBytes + limits.MinimumFreeBytes ||
                    status.PendingCount != 0 || status.PendingBytes != 0 || status.LastReceiptAtUtc is null ||
                    retained.HasUnsettledWork() || status.AvailableSpoolBytes != limits.MaximumStoredBytes - priorStorage)
                    throw new InvalidDataException("The settled V2 captures did not retain their expected journal charge after reopen.");
                var exact = await session.AcquireAsync(firstCommand!, retained, () => true, () => true, _ => true,
                    (_, _) => throw new InvalidDataException("Replaying settled evidence contacted the execution authority."), cancellation);
                if (exact is not { State: CaptureExecutionDisposition.AlreadyDurable } || exact.Pending != firstEvidence ||
                    simulator.Executions != total)
                    throw new InvalidDataException("The original settled V2 capture was unavailable for exact replay.");
            }

            var projectedRecords = ProjectedRecords(options.Hours);
            var projectedCharge = ProjectedCharge(projectedRecords);
            var retainedHours = retentionHours ?? options.Hours;
            var retainedRecords = ProjectedRecords(retainedHours);
            var retainedCharge = ProjectedCharge(retainedRecords);
            var inFlightReserve = SyntheticCaptureJournal.OnDemandFrameReservationBytes;
            var fitsOutage = projectedCharge + inFlightReserve <= limits.MaximumStoredBytes;
            var fitsRetention = retainedCharge + inFlightReserve <= limits.MaximumStoredBytes;
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                schemaVersion = "1.0",
                measurement = "SYNTHETIC_V2_ON_DEMAND_EDGE_SQLITE",
                assumptions = options,
                system = new { os = RuntimeInformation.OSDescription, architecture = RuntimeInformation.OSArchitecture.ToString() },
                samples,
                checks = new { acknowledgedAllFrames = true, reopenedExactEvidence = true,
                    blockedNewExecutionAtCap = true, replayDidNotReexecute = true,
                    retainedChargeAfterReceiptAndReopen = true, settledExactReplay = true },
                retainedChargedBytesAfterSettlement = priorStorage,
                observedLogicalFileHighWaterBytes = observedFiles,
                projection = new { projectedRecords, maxObservedChargedBytesPerCapture = maxCharge,
                    projectedChargedJournalBytes = projectedCharge, inFlightFrameReserveBytes = inFlightReserve,
                    defaultJournalLimitBytes = CaptureSpoolLimits.DefaultMaximumStoredBytes,
                    fitsDefaultLogicalJournal = projectedCharge + inFlightReserve <= CaptureSpoolLimits.DefaultMaximumStoredBytes,
                    configuredJournalLimitBytes = limits.MaximumStoredBytes,
                    minimumFreeSpaceReserveBytes = limits.MinimumFreeBytes, fitsConfiguredLogicalJournal = fitsOutage,
                    retainedHours, retentionHorizonExplicit = retentionHours.HasValue,
                    projectedRetainedRecords = retainedRecords, projectedRetainedJournalBytes = retainedCharge,
                    fitsConfiguredRetention = fitsRetention },
            }, new JsonSerializerOptions(WireJson.Options) { WriteIndented = true }));
            return fitsRetention ? 0 : 1;

            long ProjectedRecords(int hours) => checked((long)decimal.Ceiling(options.RecordsPerSecond * hours * 3600));

            long ProjectedCharge(long records) => checked((long)decimal.Ceiling(records * (decimal)maxCharge *
                (1 + options.HeadroomPercent / 100m)));

            SignedCaptureV2 NewCommand()
            {
                var now = clock.GetUtcNow();
                return new SignedCaptureV2("2.0", Guid.NewGuid(), lane.TenantId, facilityId, lane.GatewayId, lane.DeviceId,
                    lane.AssignmentId, lane.GenerationText, sessionId, Guid.NewGuid(), Guid.NewGuid(), 1,
                    WireJson.Utc(now.AddSeconds(-1)), WireJson.Utc(now.AddMinutes(1)), lane.ProfileLockSha256,
                    WireJson.Sha256("synthetic-capture-v2-sizing-context"u8), CaptureV2.ReferenceAcquire);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            scratch.Delete(recursive: true);
        }
    }

    private static long Length(string path)
    {
        var file = new FileInfo(path);
        return file.Exists ? file.Length : 0;
    }

    private static void ValidatePending(JournalStatus status, int count, long bytes)
    {
        if (status.PendingCount != count || status.PendingBytes != bytes || status.LastReceiptAtUtc is not null)
            throw new InvalidDataException("The V2 journal changed pending evidence without a receipt.");
    }

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed record Sample(int PendingCaptures, long PendingPayloadBytes, long ChargedJournalBytes,
        long ObservedLogicalFileHighWaterBytes);

    private sealed class Loopback(TcpClient client, Task simulator) : IAsyncDisposable
    {
        internal NetworkStream Stream => client.GetStream();

        internal static async Task<Loopback> ConnectAsync(SyntheticCaptureDevice device, CancellationToken cancellation)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(1);
            var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            try
            {
                await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, cancellation);
                var peer = await listener.AcceptTcpClientAsync(cancellation);
                peer.NoDelay = true;
                return new Loopback(client, ServeAsync(peer, device, cancellation));
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        private static async Task ServeAsync(TcpClient peer, SyntheticCaptureDevice device, CancellationToken cancellation)
        {
            using (peer)
                await device.RunSessionAsync(peer.GetStream(), null, cancellation);
        }

        public async ValueTask DisposeAsync()
        {
            client.Dispose();
            await simulator;
        }
    }
}
