using System.Globalization;

internal sealed record Options(int BatchSize, int Batches, decimal RecordsPerSecond, int Hours, int HeadroomPercent,
    long ArtifactAllowanceBytes)
{
    internal static Options? Parse(string[] args)
    {
        if (args.Length != 7 || args[0] is not ("--synthetic" or "--capture-v2") ||
            !TryInt32(args[1], 100, 5000, out var batch) ||
            !TryInt32(args[2], 3, 10, out var batches) ||
            !TryInt32(args[4], 1, 168, out var hours) ||
            !TryInt32(args[5], 0, 300, out var headroom) ||
            !TryInt64(args[6], 0, 10L * 1024 * 1024 * 1024 * 1024, out var artifacts) ||
            args[3].Length is < 1 or > 8 ||
            !decimal.TryParse(args[3], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var rate) ||
            rate is < 0.001m or > 1000m || rate.ToString("0.###", CultureInfo.InvariantCulture) != args[3])
            return null;
        return new(batch, batches, rate, hours, headroom, artifacts);
    }

    private static bool TryInt32(string text, int minimum, int maximum, out int value)
    {
        value = 0;
        if (!TryInt64(text, minimum, maximum, out var parsed))
            return false;
        value = (int)parsed;
        return true;
    }

    private static bool TryInt64(string text, long minimum, long maximum, out long value)
    {
        value = 0;
        return text.Length is >= 1 and <= 14 &&
            long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) &&
            value >= minimum && value <= maximum && value.ToString(CultureInfo.InvariantCulture) == text;
    }
}

internal sealed record FileSizes(long DatabaseBytes, long WalBytes, long SharedMemoryBytes)
{
    internal bool Valid => DatabaseBytes > 0 && WalBytes >= 0 && SharedMemoryBytes >= 0;

    internal FileSizes Max(FileSizes sample) => new(Math.Max(DatabaseBytes, sample.DatabaseBytes),
        Math.Max(WalBytes, sample.WalBytes), Math.Max(SharedMemoryBytes, sample.SharedMemoryBytes));
}

internal sealed record BatchMeasurement(long Records, long PendingPayloadBytes, FileSizes BeforeCheckpoint,
    FileSizes AfterCheckpoint, FileSizes ObservedHighWater);

internal sealed record Projection(long ProjectedRecords, decimal MaxObservedDatabaseBytesPerRecord,
    long BaselineDatabaseBytes, long ObservedMaxWalBytes, long ObservedMaxSharedMemoryBytes, long ProjectedJournalBytes,
    long SeparateArtifactAllowanceBytes, long ProjectedTotalBytes);

internal static class SpoolSizing
{
    internal static Projection Estimate(Options options, IReadOnlyList<BatchMeasurement> samples)
    {
        if (samples.Count != options.Batches + 1 || options.BatchSize <= 0 || options.Batches <= 0 ||
            options.RecordsPerSecond <= 0 || options.Hours <= 0 || options.HeadroomPercent < 0 || options.ArtifactAllowanceBytes < 0)
            throw new InvalidDataException("Invalid projection assumptions or batch length.");

        var baseline = samples[0];
        decimal marginal = 0;
        long maximumWal = 0;
        long maximumSharedMemory = 0;
        for (var index = 0; index < samples.Count; index++)
        {
            var sample = samples[index];
            if (sample.Records != (long)index * options.BatchSize ||
                !sample.BeforeCheckpoint.Valid || !sample.AfterCheckpoint.Valid || !sample.ObservedHighWater.Valid ||
                sample.ObservedHighWater != sample.ObservedHighWater.Max(sample.BeforeCheckpoint).Max(sample.AfterCheckpoint) ||
                (index == 0 && sample.PendingPayloadBytes != 0))
                throw new InvalidDataException("Invalid journal measurement.");

            maximumWal = Math.Max(maximumWal, sample.ObservedHighWater.WalBytes);
            maximumSharedMemory = Math.Max(maximumSharedMemory, sample.ObservedHighWater.SharedMemoryBytes);
            if (index == 0)
                continue;
            var previous = samples[index - 1];
            if (sample.PendingPayloadBytes <= previous.PendingPayloadBytes ||
                sample.AfterCheckpoint.DatabaseBytes < previous.AfterCheckpoint.DatabaseBytes)
                throw new InvalidDataException("The pending journal measurements moved backward.");
            var growth = sample.AfterCheckpoint.DatabaseBytes - previous.AfterCheckpoint.DatabaseBytes;
            marginal = Math.Max(marginal, (decimal)growth / options.BatchSize);
        }

        if (marginal <= 0)
            throw new InvalidDataException("The journal did not show measurable database growth.");
        var records = checked((long)decimal.Ceiling(options.RecordsPerSecond * options.Hours * 3600));
        var total = checked((long)decimal.Ceiling((baseline.AfterCheckpoint.DatabaseBytes +
            marginal * records + maximumWal + maximumSharedMemory) * (1 + options.HeadroomPercent / 100m)));
        return new Projection(records, marginal, baseline.AfterCheckpoint.DatabaseBytes, maximumWal, maximumSharedMemory,
            total, options.ArtifactAllowanceBytes, checked(total + options.ArtifactAllowanceBytes));
    }
}
