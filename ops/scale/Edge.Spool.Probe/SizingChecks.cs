internal static class SizingChecks
{
    internal static void Run()
    {
        Require(Options.Parse(["--synthetic", "100", "3", "0.125", "72", "25", "0"]) is
            { BatchSize: 100, Batches: 3, RecordsPerSecond: 0.125m, Hours: 72 }, "canonical options");
        foreach (var invalid in new[]
        {
            new[] { "--synthetic", "99", "3", "1", "72", "25", "0" },
            ["--synthetic", "100", "11", "1", "72", "25", "0"],
            ["--synthetic", "100", "3", "0", "72", "25", "0"],
            ["--synthetic", "100", "3", "1e2", "72", "25", "0"],
            ["--synthetic", "100", "3", "1,5", "72", "25", "0"],
            ["--synthetic", "100", "3", "1.000", "72", "25", "0"],
            ["--synthetic", "100", "3", "1", "169", "25", "0"],
            ["--synthetic", "100", "3", "1", "72", "301", "0"],
            ["--synthetic", "100", "3", "1", "72", "25", "-1"],
            ["--synthetic", "100", "3", "1", "72", "25", "10995116277761"],
        })
            Require(Options.Parse(invalid) is null, "rejected operating bounds");

        var options = new Options(100, 3, 1, 1, 25, 777);
        var samples = new[]
        {
            Sample(0, 1024, 0, 0), Sample(100, 1124, 50, 20),
            Sample(200, 1524, 25, 20), Sample(300, 1724, 10, 15),
        };
        var estimate = SpoolSizing.Estimate(options, samples);
        Require(estimate.ProjectedRecords == 3600 && estimate.MaxObservedDatabaseBytesPerRecord == 4 &&
            estimate.ProjectedJournalBytes == 19368 && estimate.SeparateArtifactAllowanceBytes == 777 &&
            estimate.ProjectedTotalBytes == 20145, "worst batch, separate WAL/SHM, headroom and artifacts");
        Require(SpoolSizing.Estimate(options with { Hours = 72, RecordsPerSecond = 0.125m }, samples).ProjectedRecords == 32400,
            "fractional synthetic rate across 72 hours");
        Refused(() => SpoolSizing.Estimate(options, samples[..^1]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], samples[2], samples[1], samples[3]]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], samples[1] with { PendingPayloadBytes = 0 }, samples[2], samples[3]]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], samples[1], Sample(200, 1024, 25, 20), samples[3]]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], samples[1], Sample(200, 1524, -1, 20), samples[3]]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], samples[1], samples[2],
            samples[3] with { ObservedHighWater = new FileSizes(1500, 1, 1) }]));
        Refused(() => SpoolSizing.Estimate(options, [samples[0], Sample(100, 1024, 1, 1),
            Sample(200, 1024, 1, 1), Sample(300, 1024, 1, 1)]));
    }

    private static BatchMeasurement Sample(long records, long database, long wal, long sharedMemory)
    {
        var sizes = new FileSizes(database, wal, sharedMemory);
        return new BatchMeasurement(records, records * 64, sizes, sizes, sizes);
    }

    private static void Refused(Action action)
    {
        try
        {
            action();
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new InvalidOperationException("Invalid measured spool input was accepted.");
    }

    private static void Require(bool condition, string assertion)
    {
        if (!condition)
            throw new InvalidOperationException("Spool sizing self-check failed. " + assertion);
    }
}
