using System.Diagnostics.Metrics;

namespace DeviceConnect.Contracts;

public static class OperationalMetrics
{
    public const string MeterName = "DeviceConnect.Kernel";
    private static readonly Meter Meter = new(MeterName, "1.0.0");
    private static readonly Counter<long> ProtocolResponses = Meter.CreateCounter<long>("dc.protocol.responses");

    public static void RecordResponse(string surface, int status, string code) =>
        ProtocolResponses.Add(1, new KeyValuePair<string, object?>("surface", surface),
            new KeyValuePair<string, object?>("status", status), new KeyValuePair<string, object?>("code", code));
}
