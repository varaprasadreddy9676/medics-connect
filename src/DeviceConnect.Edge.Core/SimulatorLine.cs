using System.Text;

namespace DeviceConnect.Edge.Core;

public static class SimulatorLine
{
    public const int MaximumBytes = 4096;

    public static string? ReadMessageId(ReadOnlySpan<byte> frame)
    {
        ReadOnlySpan<byte> prefix = "DC1|MID="u8;
        if (frame.IsEmpty || frame[^1] != (byte)'\n' || !frame.StartsWith(prefix))
        {
            return null;
        }

        var fields = frame[prefix.Length..];
        var separator = fields.IndexOf((byte)'|');
        if (separator is < 1 or > 64)
        {
            return null;
        }

        var id = fields[..separator];
        foreach (var value in id)
        {
            if (value is not (>= (byte)'A' and <= (byte)'Z') and
                not (>= (byte)'0' and <= (byte)'9') and
                not ((byte)'.' or (byte)'_' or (byte)'-'))
            {
                return null;
            }
        }

        return Encoding.ASCII.GetString(id);
    }
}
