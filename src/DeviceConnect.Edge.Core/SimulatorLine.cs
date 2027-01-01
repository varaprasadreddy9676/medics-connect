using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Core;

public static class SimulatorLine
{
    public const int MaximumBytes = 4096;

    public static string? ReadMessageId(ReadOnlySpan<byte> frame) => SimulatorFraming.ReadMessageId(frame);
}
