using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace DeviceConnect.Contracts;

public sealed partial record ReferenceCaptureFrameV2(
    string Mode,
    string SourceMessageId,
    Guid? CommandId,
    Guid DeviceSessionId,
    Guid ContextId,
    Guid IssuanceId,
    int ContextVersion,
    string CorrelationSha256,
    string SourceStatus,
    string RightLexeme,
    string LeftLexeme)
{
    public const string OnDemand = "ON_DEMAND";
    public const string Unsolicited = "UNSOLICITED";
    public const string Final = "FINAL";
    public const int MaximumBytes = 4096;

    public static ReferenceCaptureFrameV2 Parse(ReadOnlySpan<byte> bytes)
    {
        var fields = ReferenceCaptureLinkV2.ReadLine(bytes).Split('|');
        if (fields.Length != 12 || fields[0] != "DC2" ||
            Value(fields[1], "MODE") is not (OnDemand or Unsolicited) ||
            !WireJson.IsSourceMessageId(Value(fields[2], "MID")) ||
            !WireJson.IsId(Value(fields[4], "SESS")) || !WireJson.IsId(Value(fields[5], "CTX")) ||
            !WireJson.IsId(Value(fields[6], "ISS")) || !TryRevision(Value(fields[7], "REV"), out var revision) ||
            !WireJson.IsDigest(Value(fields[8], "CORR")) ||
            !ValidDecimal().IsMatch(Value(fields[10], "R")) || !ValidDecimal().IsMatch(Value(fields[11], "L")))
        {
            throw Invalid();
        }

        var mode = Value(fields[1], "MODE");
        var source = Value(fields[2], "MID");
        var command = Value(fields[3], "CMD");
        var status = Value(fields[9], "STATUS");
        Guid? commandId = null;
        if (mode == OnDemand)
        {
            if (!WireJson.IsId(command) || status != Final || source != SourceIdForCommand(Guid.Parse(command)))
            {
                throw Invalid();
            }

            commandId = Guid.Parse(command);
        }
        else if (command != "-" || status is not (Final or "PRELIMINARY" or "CORRECTED" or "QC"))
        {
            throw Invalid();
        }

        return new ReferenceCaptureFrameV2(mode, source, commandId, Guid.Parse(Value(fields[4], "SESS")),
            Guid.Parse(Value(fields[5], "CTX")), Guid.Parse(Value(fields[6], "ISS")), revision,
            Value(fields[8], "CORR"), status, Value(fields[10], "R"), Value(fields[11], "L"));
    }

    public byte[] Encode()
    {
        var command = CommandId?.ToString("D") ?? "-";
        var bytes = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"DC2|MODE={Mode}|MID={SourceMessageId}|CMD={command}|SESS={DeviceSessionId:D}|CTX={ContextId:D}|ISS={IssuanceId:D}|REV={ContextVersion}|CORR={CorrelationSha256}|STATUS={SourceStatus}|R={RightLexeme}|L={LeftLexeme}\n"));
        if (Parse(bytes) != this)
        {
            throw Invalid();
        }

        return bytes;
    }

    public static string SourceIdForCommand(Guid commandId) => commandId.ToString("N").ToUpperInvariant();

    internal static bool TryRevision(string field, out int version) =>
        int.TryParse(field, NumberStyles.None, CultureInfo.InvariantCulture, out version) &&
        version > 0 && field == version.ToString(CultureInfo.InvariantCulture);

    internal static string Value(string field, string key) =>
        field.Length > key.Length && field[key.Length] == '=' && field.StartsWith(key, StringComparison.Ordinal)
            ? field[(key.Length + 1)..] : "";

    internal static WireException Invalid() => new("INVALID_CAPTURE_FRAME");

    [GeneratedRegex(@"\A[0-9]{1,6}(\.[0-9]{1,6})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValidDecimal();
}

public sealed record ReferenceAcquireV2(
    Guid CommandId, Guid DeviceSessionId, Guid ContextId, Guid IssuanceId, int ContextVersion,
    string CorrelationSha256, string DeadlineUtc)
{
    public static ReferenceAcquireV2 From(SignedCaptureV2 command) => new(
        command.CommandId, command.DeviceSessionId, command.ContextId, command.IssuanceId, command.ContextVersion,
        command.CorrelationSha256, command.RequestedDeadlineUtc);

    public static ReferenceAcquireV2 Parse(ReadOnlySpan<byte> bytes)
    {
        var fields = ReferenceCaptureLinkV2.ReadLine(bytes).Split('|');
        if (fields.Length != 9 || fields[0] != "DC2" || fields[1] != "ACQUIRE" ||
            !WireJson.IsId(Value(fields[2], "CMD")) || !WireJson.IsId(Value(fields[3], "SESS")) ||
            !WireJson.IsId(Value(fields[4], "CTX")) || !WireJson.IsId(Value(fields[5], "ISS")) ||
            !ReferenceCaptureFrameV2.TryRevision(Value(fields[6], "REV"), out var revision) ||
            !WireJson.IsDigest(Value(fields[7], "CORR")) || !WireJson.IsUtc(Value(fields[8], "UNTIL")))
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        return new ReferenceAcquireV2(Guid.Parse(Value(fields[2], "CMD")), Guid.Parse(Value(fields[3], "SESS")),
            Guid.Parse(Value(fields[4], "CTX")), Guid.Parse(Value(fields[5], "ISS")), revision,
            Value(fields[7], "CORR"), Value(fields[8], "UNTIL"));
    }

    public byte[] Encode()
    {
        var bytes = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"DC2|ACQUIRE|CMD={CommandId:D}|SESS={DeviceSessionId:D}|CTX={ContextId:D}|ISS={IssuanceId:D}|REV={ContextVersion}|CORR={CorrelationSha256}|UNTIL={DeadlineUtc}\n"));
        if (Parse(bytes) != this)
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        return bytes;
    }

    public bool Matches(ReferenceCaptureFrameV2 frame) =>
        frame.Mode == ReferenceCaptureFrameV2.OnDemand && frame.CommandId == CommandId && frame.DeviceSessionId == DeviceSessionId &&
        frame.ContextId == ContextId && frame.IssuanceId == IssuanceId && frame.ContextVersion == ContextVersion &&
        frame.CorrelationSha256 == CorrelationSha256 && frame.SourceMessageId == ReferenceCaptureFrameV2.SourceIdForCommand(CommandId);

    private static string Value(string field, string key) => ReferenceCaptureFrameV2.Value(field, key);
}

public static class ReferenceCaptureLinkV2
{
    public static byte[] Hello(Guid session, Guid nonce) => Encoding.ASCII.GetBytes($"DC2|HELLO|SESS={session:D}|NONCE={nonce:D}\n");
    public static byte[] Peer(Guid session, Guid device, Guid nonce) =>
        Encoding.ASCII.GetBytes($"DC2|SESSION|SESS={session:D}|DEVICE={device:D}|NONCE={nonce:D}\n");
    public static byte[] Ack(string sourceMessageId, Guid rawId)
    {
        if (!WireJson.IsSourceMessageId(sourceMessageId) || rawId == Guid.Empty)
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        return Encoding.ASCII.GetBytes($"DC2|ACK|MID={sourceMessageId}|RAW={rawId:D}\n");
    }

    public static (Guid Session, Guid Nonce) ReadHello(ReadOnlySpan<byte> bytes)
    {
        var fields = ReadLine(bytes).Split('|');
        if (fields.Length != 4 || fields[0] != "DC2" || fields[1] != "HELLO" ||
            !WireJson.IsId(ReferenceCaptureFrameV2.Value(fields[2], "SESS")) ||
            !WireJson.IsId(ReferenceCaptureFrameV2.Value(fields[3], "NONCE")))
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        return (Guid.Parse(ReferenceCaptureFrameV2.Value(fields[2], "SESS")),
            Guid.Parse(ReferenceCaptureFrameV2.Value(fields[3], "NONCE")));
    }

    public static (string SourceMessageId, Guid RawId) ReadAck(ReadOnlySpan<byte> bytes)
    {
        var fields = ReadLine(bytes).Split('|');
        if (fields.Length != 4 || fields[0] != "DC2" || fields[1] != "ACK" ||
            !WireJson.IsSourceMessageId(ReferenceCaptureFrameV2.Value(fields[2], "MID")) ||
            !WireJson.IsId(ReferenceCaptureFrameV2.Value(fields[3], "RAW")))
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        return (ReferenceCaptureFrameV2.Value(fields[2], "MID"), Guid.Parse(ReferenceCaptureFrameV2.Value(fields[3], "RAW")));
    }

    internal static string ReadLine(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is < 2 or > ReferenceCaptureFrameV2.MaximumBytes || bytes[^1] != (byte)'\n')
        {
            throw ReferenceCaptureFrameV2.Invalid();
        }

        foreach (var value in bytes[..^1])
        {
            if (value is < 0x20 or > 0x7e)
            {
                throw ReferenceCaptureFrameV2.Invalid();
            }
        }

        return Encoding.ASCII.GetString(bytes[..^1]);
    }
}
