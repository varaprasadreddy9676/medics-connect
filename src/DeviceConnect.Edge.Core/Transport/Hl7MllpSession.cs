using System.Globalization;
using System.Text;

namespace DeviceConnect.Edge.Core.Transport;

internal static class Hl7MllpSession
{
    private const byte Start = 0x0b;
    private static readonly byte[] End = [0x1c, 0x0d];

    public static async Task RunAsync(ReferenceSessionState state, CancellationToken cancellationToken)
    {
        var ordinal = 0;
        while (await state.Reader.ReadByteAsync(cancellationToken) is { } first)
        {
            var frame = await state.Reader.ReadFrameAsync(first, End, null, cancellationToken);
            if (frame.Issue is not null)
            {
                await state.CommitAsync(state.ConnectionId, checked(++ordinal), TransportEvidenceKind.Incomplete,
                    frame.Bytes, null, frame.Issue, cancellationToken);
                return;
            }

            var header = first == Start ? ReadHeader(frame.Bytes.AsSpan(1, frame.Bytes.Length - 3)) : null;
            if (header is null || !header.ReferenceVariant)
            {
                await state.CommitAsync(state.ConnectionId, checked(++ordinal), TransportEvidenceKind.Rejected, frame.Bytes,
                    header?.ControlId, header is null ? "MLLP_INVALID_HEADER" : "MLLP_UNSUPPORTED_VARIANT", cancellationToken);
                if (header is null)
                {
                    return;
                }

                await state.SendReplyAsync(Acknowledgement(header, "AR"), cancellationToken);
                continue;
            }

            var evidence = await state.CommitAsync(state.ConnectionId, checked(++ordinal), TransportEvidenceKind.CompleteFrame,
                frame.Bytes, header.ControlId, null, cancellationToken);
            var code = ReferenceSessionState.IsDurable(evidence) ? "AA" :
                evidence == EvidenceCommitStatus.Refused ? "AR" : "AE";
            await state.SendReplyAsync(Acknowledgement(header, code), cancellationToken);
            if (evidence == EvidenceCommitStatus.Unavailable)
            {
                return;
            }
        }
    }

    private static Hl7Header? ReadHeader(ReadOnlySpan<byte> payload)
    {
        var firstEnd = payload.IndexOf((byte)'\r');
        if (firstEnd is < 1 or > 2048 || payload[^1] != (byte)'\r')
        {
            return null;
        }

        foreach (var value in payload)
        {
            if (value != (byte)'\r' && value is (< 0x20 or > 0x7e))
            {
                return null;
            }
        }

        var fields = Encoding.ASCII.GetString(payload[..firstEnd]).Split('|');
        if (fields.Length < 12 || fields[0] != "MSH" ||
            !SafeIdentifier(fields[2]) || !SafeIdentifier(fields[3]) || !SafeIdentifier(fields[9]))
        {
            return null;
        }

        var supported = fields[1] == "^~\\&" &&
            fields[8] is "ORU^R01" or "ORU^R01^ORU_R01" &&
            fields[10] is "T" or "D" && fields[11] == "2.5.1" &&
            (fields.Length <= 14 || fields[14].Length == 0) && (fields.Length <= 15 || fields[15].Length == 0);
        return new Hl7Header(fields[2], fields[3], fields[9], supported);
    }

    private static bool SafeIdentifier(string field) => field.Length is > 0 and <= 64 &&
        field.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.');

    private static byte[] Acknowledgement(Hl7Header header, string code)
    {
        var time = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss+0000", CultureInfo.InvariantCulture);
        var text = $"MSH|^~\\&|DEVICE_CONNECT|SYNTHETIC|{header.Application}|{header.Facility}|{time}||ACK^R01^ACK|{Guid.NewGuid():N}|T|2.5.1\rMSA|{code}|{header.ControlId}\r";
        return [Start, ..Encoding.ASCII.GetBytes(text), ..End];
    }

    private sealed record Hl7Header(string Application, string Facility, string ControlId, bool ReferenceVariant);
}
