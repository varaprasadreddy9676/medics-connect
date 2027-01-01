using System.Collections.Frozen;
using DeviceConnect.Contracts;

namespace DeviceConnect.Studio;

/// <summary>Exact synthetic bytes approved by the host, independently of any submitted fixture label or digest.</summary>
public sealed class StudioFixtureApproval
{
    public const int MaximumDigests = 256;
    private readonly FrozenSet<string> digests;

    public StudioFixtureApproval(IEnumerable<string> approvedDigests)
    {
        ArgumentNullException.ThrowIfNull(approvedDigests);
        var entries = approvedDigests.Take(MaximumDigests + 1).ToArray();
        if (entries.Length > MaximumDigests || entries.Any(entry => !WireJson.IsDigest(entry)) ||
            entries.Distinct(StringComparer.Ordinal).Count() != entries.Length)
            throw new InvalidDataException("Invalid Studio synthetic fixture allowlist.");
        digests = entries.ToFrozenSet(StringComparer.Ordinal);
    }

    public StudioFixtureV1[]? Normalize(IReadOnlyList<StudioFixtureV1>? fixtures)
    {
        if (fixtures is not { Count: >= 1 and <= 30 } || fixtures.Any(fixture => !Allows(fixture)))
            return null;

        return fixtures.OrderBy(fixture => fixture.FixtureId, StringComparer.Ordinal).ToArray();
    }

    private bool Allows(StudioFixtureV1? fixture)
    {
        if (fixture is not { ExpectedObservations.Length: <= 2 } || !WireJson.IsDigest(fixture.EvidenceSha256) ||
            !digests.Contains(fixture.EvidenceSha256) || fixture.ExpectedObservations.Any(row =>
                row is null || row.Position is not (1 or 2) || row.Code is not ("reference.right" or "reference.left") ||
                row.SourceField is not ("R" or "L") || row.Laterality is not ("RIGHT" or "LEFT") ||
                row.UnitOriginal is not null || row.DecimalScale is < 0 or > 6 ||
                !IsDecimal(row.ValueOriginal) || !IsDecimal(row.ValueDecimal)))
            return false;

        return ReferenceStudio.Decode(fixture.EvidenceBase64) is { } bytes &&
            WireJson.Sha256(bytes) == fixture.EvidenceSha256;
    }

    private static bool IsDecimal(string? value)
    {
        if (value is not { Length: >= 1 and <= 13 })
            return false;
        var point = value.IndexOf('.');
        return (point < 0 ? value.Length <= 6 : point is >= 1 and <= 6 && value.Length - point is >= 2 and <= 7) &&
            value.Where((_, index) => index != point).All(char.IsAsciiDigit);
    }
}
