namespace DeviceConnect.Edge.Core.Transport;

internal static class AstmReferenceSession
{
    private const byte StartFrame = 0x02;
    private const byte Final = 0x03;
    private const byte EndTransfer = 0x04;
    private const byte Enquiry = 0x05;
    private const byte Intermediate = 0x17;
    private const int MaximumTransferFrames = 512;
    private const int MaximumConsecutiveRefusals = 6;
    private const int MaximumTransferEvents = 4096;
    private static readonly byte[] Ack = [0x06];
    private static readonly byte[] Nak = [0x15];
    private static readonly byte[] LineEnd = [0x0d, 0x0a];

    public static async Task RunAsync(ReferenceSessionState state, CancellationToken cancellationToken)
    {
        while (await state.Reader.ReadByteAsync(cancellationToken) is { } control)
        {
            var transfer = Guid.NewGuid();
            if (control != Enquiry)
            {
                await state.CommitAsync(transfer, 0, TransportEvidenceKind.Rejected, [control], null,
                    "ASTM_EXPECTED_ENQ", cancellationToken);
                await state.SendReplyAsync(Nak, cancellationToken);
                return;
            }

            var started = state.CreateEvidence(transfer, 0, TransportEvidenceKind.TransferStarted, [control], null, null);
            var ready = await state.CommitAsync(started, cancellationToken);
            await state.SendReplyAsync(ReferenceSessionState.IsDurable(ready) ? Ack : Nak, cancellationToken);
            if (!ReferenceSessionState.IsDurable(ready) || !await ReceiveTransferAsync(state, started, cancellationToken))
            {
                return;
            }
        }
    }

    private static async Task<bool> ReceiveTransferAsync(
        ReferenceSessionState state, TransportEvidence started, CancellationToken cancellationToken)
    {
        var transfer = started.TransferId;
        TransportEvidence? previous = null;
        var frameCount = 0;
        var ordinal = 0;
        var refusals = 0;
        var finalFrame = false;
        var events = 0;
        while (refusals < MaximumConsecutiveRefusals && events++ < MaximumTransferEvents)
        {
            var (control, issue) = await state.Reader.ReadControlAsync(true, cancellationToken);
            if (control is null)
            {
                await state.CommitAsync(transfer, checked(++ordinal), TransportEvidenceKind.Incomplete, [], null,
                    issue ?? "ASTM_TRANSFER_INTERRUPTED", cancellationToken);
                return false;
            }

            if (control == Enquiry && frameCount == 0 && refusals == 0)
            {
                var stillReady = await state.CommitAsync(started, cancellationToken);
                await state.SendReplyAsync(ReferenceSessionState.IsDurable(stillReady) ? Ack : Nak, cancellationToken);
                if (!ReferenceSessionState.IsDurable(stillReady))
                {
                    return false;
                }

                continue;
            }

            if (control == EndTransfer)
            {
                var finish = await state.CommitAsync(transfer, checked(++ordinal),
                    finalFrame ? TransportEvidenceKind.TransferCompleted : TransportEvidenceKind.Incomplete, [EndTransfer], null,
                    finalFrame ? null : "ASTM_EOT_BEFORE_FINAL_FRAME", cancellationToken);
                return finalFrame && ReferenceSessionState.IsDurable(finish);
            }

            if (control != StartFrame)
            {
                await state.CommitAsync(transfer, checked(++ordinal), TransportEvidenceKind.Rejected, [control.Value], null,
                    "ASTM_UNEXPECTED_CONTROL", cancellationToken);
                await state.SendReplyAsync(Nak, cancellationToken);
                refusals++;
                continue;
            }

            var frame = await state.Reader.ReadFrameAsync(StartFrame, LineEnd, null, cancellationToken);
            if (frame.Issue is not null)
            {
                await state.CommitAsync(transfer, checked(++ordinal), TransportEvidenceKind.Incomplete, frame.Bytes,
                    null, frame.Issue, cancellationToken);
                if (frame.Issue == "FRAME_TOO_LONG")
                {
                    await state.SendReplyAsync(Nak, cancellationToken);
                }

                return false;
            }

            if (previous is not null && frame.Bytes.AsSpan().SequenceEqual(previous.WireBytes.Span))
            {
                var known = await state.CommitAsync(previous, cancellationToken);
                await state.SendReplyAsync(ReferenceSessionState.IsDurable(known) ? Ack : Nak, cancellationToken);
                if (!ReferenceSessionState.IsDurable(known))
                {
                    return false;
                }

                continue;
            }

            var validation = ValidateFrame(frame.Bytes, frameCount, finalFrame);
            if (validation is not null)
            {
                await state.CommitAsync(transfer, checked(++ordinal), TransportEvidenceKind.Rejected, frame.Bytes,
                    null, validation, cancellationToken);
                await state.SendReplyAsync(Nak, cancellationToken);
                refusals++;
                continue;
            }

            var accepted = state.CreateEvidence(transfer, checked(++ordinal), TransportEvidenceKind.TransferFragment,
                frame.Bytes, null, null);
            var committed = await state.CommitAsync(accepted, cancellationToken);
            if (!ReferenceSessionState.IsDurable(committed))
            {
                await state.SendReplyAsync(Nak, cancellationToken);
                return false;
            }

            previous = accepted;
            finalFrame = frame.Bytes[^5] == Final;
            frameCount++;
            refusals = 0;
            await state.SendReplyAsync(Ack, cancellationToken);
        }

        await state.CommitAsync(transfer, checked(++ordinal), TransportEvidenceKind.Incomplete, [], null,
            refusals >= MaximumConsecutiveRefusals ? "ASTM_REFUSAL_LIMIT" : "ASTM_TRANSFER_LIMIT", cancellationToken);
        return false;
    }

    private static string? ValidateFrame(ReadOnlySpan<byte> bytes, int frameCount, bool finalFrame)
    {
        if (bytes.Length < 8 || bytes[0] != StartFrame || bytes[^5] is not (Final or Intermediate) ||
            bytes[1] is < (byte)'0' or > (byte)'7')
        {
            return "ASTM_INVALID_FRAME";
        }

        if (finalFrame || frameCount >= MaximumTransferFrames || bytes[1] != (byte)('0' + (frameCount + 1) % 8))
        {
            return "ASTM_FRAME_SEQUENCE";
        }

        var high = HexValue(bytes[^4]);
        var low = HexValue(bytes[^3]);
        if (high < 0 || low < 0)
        {
            return "ASTM_CHECKSUM_FORMAT";
        }

        var checksum = 0;
        foreach (var value in bytes[1..^4])
        {
            checksum = (checksum + value) & 0xff;
        }

        if (checksum != (high << 4 | low))
        {
            return "ASTM_CHECKSUM_MISMATCH";
        }

        foreach (var value in bytes[2..^5])
        {
            if (value != 0x0d && value is (< 0x20 or > 0x7e))
            {
                return "ASTM_UNSUPPORTED_CHARACTER_SET";
            }
        }

        return null;
    }

    private static int HexValue(byte value) => value switch
    {
        >= (byte)'0' and <= (byte)'9' => value - '0',
        >= (byte)'A' and <= (byte)'F' => value - 'A' + 10,
        _ => -1,
    };
}
