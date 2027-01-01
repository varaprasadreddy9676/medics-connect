using System.Globalization;

namespace DeviceConnect.Contracts;

public sealed record RelayGrantExpectation(Guid RelayId, long Epoch)
{
    public const string RelayIdHeader = "X-DeviceConnect-Relay-Id";
    public const string GrantEpochHeader = "X-DeviceConnect-Grant-Epoch";

    public string EpochText => Epoch.ToString(CultureInfo.InvariantCulture);

    public static RelayGrantExpectation? Parse(string? relayId, string? epoch) =>
        WireJson.IsId(relayId) && WireJson.IsLaneInteger(epoch)
            ? new(Guid.Parse(relayId!), long.Parse(epoch!, NumberStyles.None, CultureInfo.InvariantCulture))
            : null;
}
