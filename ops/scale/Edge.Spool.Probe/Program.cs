using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;

if (args is ["--self-check"])
{
    SizingChecks.Run();
    Console.WriteLine("PASS spool sizing input bounds, measurement integrity and projection.");
    return 0;
}
var v2 = args.Length > 0 && args[0] == "--capture-v2";
int? retentionHours = null;
var measurementArgs = args;
if (v2 && args.Length >= 9 && args[^2] == "--retention-hours")
{
    if (!int.TryParse(args[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var horizon) ||
        horizon is < 1 or > 8760)
    {
        Console.Error.WriteLine("Use a retention horizon from 1 through 8760 hours.");
        return 2;
    }
    retentionHours = horizon;
    measurementArgs = args[..^2];
}
var sizingArgs = v2 && measurementArgs.Length == 9 ? measurementArgs[..7] : measurementArgs;
if (Options.Parse(sizingArgs) is not { } options)
{
    Console.Error.WriteLine("Usage: --synthetic|--capture-v2 <records-per-batch> <batches> <records-per-second> <hours> <headroom-percent> <artifact-reserve-bytes> [<v2-journal-limit-bytes> <v2-free-space-reserve-bytes>] [--retention-hours <v2-hours>]");
    return 2;
}

if (v2)
{
    if (CaptureV2Sizing.ParseLimits(measurementArgs.Length == 9 ? measurementArgs[7..] : []) is not { } limits)
    {
        Console.Error.WriteLine("V2 journal capacity and reserve must meet the signed assignment bounds.");
        return 2;
    }
    if (retentionHours < options.Hours)
    {
        Console.Error.WriteLine("The V2 retention horizon must include the full outage window.");
        return 2;
    }
    return await CaptureV2Sizing.RunAsync(options, limits, retentionHours);
}

var scratch = Directory.CreateTempSubdirectory("dc-edge-spool-probe-");
var key = RandomNumberGenerator.GetBytes(32);
try
{
    var path = Path.Combine(scratch.FullName, "edge.sqlite");
    var lane = new LaneIdentity(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, Guid.NewGuid(),
        WireJson.Sha256("synthetic-spool-sizing-profile"u8));
    var epoch = Guid.NewGuid();
    var measures = new List<BatchMeasurement>(options.Batches + 1);
    long payloadBytes = 0;
    Guid first = Guid.Empty;
    byte[]? firstBytes = null;

    using (var journal = OpenJournal())
    using (var observer = new SqliteConnection(new SqliteConnectionStringBuilder
    {
        DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false, DefaultTimeout = 2,
    }.ToString()))
    {
        observer.Open();
        var previousSize = Sizes();
        measures.Add(new BatchMeasurement(0, 0, previousSize, previousSize, previousSize));
        for (var batch = 0; batch < options.Batches; batch++)
        {
            var total = (batch + 1) * options.BatchSize;
            var highWater = Sizes();
            for (var index = batch * options.BatchSize + 1; index <= total; index++)
            {
                var frame = FormattableString.Invariant(
                    $"DC1|MID=SIZING-{index:D8}|CTX=SYNTHETIC-SPOOL-{index % 5:D2}|R={10 + index % 20}.0|L={10 + index % 15}.00\n");
                var bytes = Encoding.ASCII.GetBytes(frame);
                var capture = journal.Capture(bytes, epoch);
                if (capture.RawId is not { } raw || capture.Sequence != index || capture.ErrorCode is not null ||
                    capture.Reply != FormattableString.Invariant($"ACK|SIZING-{index:D8}\n"))
                    throw new InvalidDataException("The encrypted journal did not durably acknowledge the synthetic frame.");
                if (index == 1)
                {
                    first = raw;
                    firstBytes = bytes;
                }
                payloadBytes += bytes.Length;
                highWater = highWater.Max(Sizes());
            }

            ValidatePending(journal, total, payloadBytes);
            var before = Sizes();
            using var checkpoint = observer.CreateCommand();
            checkpoint.CommandText = "PRAGMA wal_checkpoint(PASSIVE)";
            using (var row = checkpoint.ExecuteReader())
            {
                if (!row.Read() || row.GetInt64(0) != 0 || row.GetInt64(1) < 0 || row.GetInt64(1) != row.GetInt64(2))
                    throw new InvalidDataException("The measurement checkpoint did not write all WAL pages.");
            }
            var after = Sizes();
            measures.Add(new BatchMeasurement(total, payloadBytes, before, after, highWater.Max(before).Max(after)));
        }
    }

    var closed = Sizes();
    using (var reopened = OpenJournal())
    {
        ValidatePending(reopened, options.BatchSize * options.Batches, payloadBytes);
        var head = reopened.ReadPending();
        if (head is null || Guid.Parse(head.RawId) != first || head.Sequence != "1" || firstBytes is null ||
            !head.DecodePayload().AsSpan().SequenceEqual(firstBytes))
            throw new InvalidDataException("Original pending journal bytes were not reconciled after reopen.");

        var replay = reopened.Capture(firstBytes, epoch);
        if (replay.RawId != first || replay.Sequence != 1 || !replay.ExactReplay)
            throw new InvalidDataException("The journal did not preserve the exact replay identity.");
        ValidatePending(reopened, options.BatchSize * options.Batches, payloadBytes);
    }

    var projection = SpoolSizing.Estimate(options, measures);
    var report = new
    {
        schemaVersion = "1.0",
        measurement = "SYNTHETIC_ENCRYPTED_EDGE_SQLITE",
        assumptions = options,
        system = new { os = RuntimeInformation.OSDescription, architecture = RuntimeInformation.OSArchitecture.ToString(),
            logicalProcessors = Environment.ProcessorCount, fileLengthUnits = "bytes" },
        samples = measures,
        afterObserverAndJournalClose = closed,
        checks = new { acknowledgedAllFrames = true, matchedPendingCountsAndPayloadBytes = true, reopenedOriginalBytes = true,
            exactReplayPreservedRawId = true },
        projection,
    };
    Console.WriteLine(JsonSerializer.Serialize(report, new JsonSerializerOptions(WireJson.Options) { WriteIndented = true }));

    EdgeJournal OpenJournal() => new(path, lane, key, maxStoredBytes: 268_435_456, minimumFreeBytes: 67_108_864);

    FileSizes Sizes() => new(Length(path), Length(path + "-wal"), Length(path + "-shm"));
    return 0;
}
finally
{
    CryptographicOperations.ZeroMemory(key);
    scratch.Delete(recursive: true);
}

static long Length(string path)
{
    var file = new FileInfo(path);
    return file.Exists ? file.Length : 0;
}

static void ValidatePending(EdgeJournal journal, long records, long bytes)
{
    var status = journal.GetStatus();
    if (status.PendingCount != records || status.PendingBytes != bytes || status.LastErrorCode is not null)
        throw new InvalidDataException($"Unexpected encrypted journal pending measurements at {records.ToString(CultureInfo.InvariantCulture)} records.");
}
