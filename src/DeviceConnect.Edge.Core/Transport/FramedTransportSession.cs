namespace DeviceConnect.Edge.Core.Transport;

public static class FramedTransportSession
{
    public static async Task RunAsync(
        Stream stream, ReferenceFramingProfile profile, ITransportEvidenceSink sink, Action<string>? report,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(sink);
        profile.Validate();
        if (!stream.CanRead || (profile.Protocol is ReferenceProtocol.Hl7Mllp251 or ReferenceProtocol.AstmReference && !stream.CanWrite))
        {
            throw new ArgumentException("The selected transport requires a compatible stream.", nameof(stream));
        }

        var state = new ReferenceSessionState(stream, profile, sink, report);
        switch (profile.Protocol)
        {
            case ReferenceProtocol.Hl7Mllp251:
                await Hl7MllpSession.RunAsync(state, cancellationToken);
                break;
            case ReferenceProtocol.AstmReference:
                await AstmReferenceSession.RunAsync(state, cancellationToken);
                break;
            default:
                await ReceiveFixedOrDelimitedAsync(state, cancellationToken);
                break;
        }
    }

    private static async Task ReceiveFixedOrDelimitedAsync(ReferenceSessionState state, CancellationToken cancellationToken)
    {
        var ordinal = 0;
        var delimiter = state.Profile.Delimiter.ToArray();
        while (await state.Reader.ReadByteAsync(cancellationToken) is { } first)
        {
            var frame = await state.Reader.ReadFrameAsync(first, delimiter, state.Profile.FixedLength, cancellationToken);
            if (frame.Issue is not null)
            {
                await state.CommitAsync(state.ConnectionId, checked(++ordinal), TransportEvidenceKind.Incomplete,
                    frame.Bytes, null, frame.Issue, cancellationToken);
                return;
            }

            var disposition = await state.CommitAsync(state.ConnectionId, checked(++ordinal),
                TransportEvidenceKind.CompleteFrame, frame.Bytes, null, null, cancellationToken);
            if (!ReferenceSessionState.IsDurable(disposition))
            {
                return;
            }
        }
    }
}

internal sealed class ReferenceSessionState(
    Stream stream, ReferenceFramingProfile profile, ITransportEvidenceSink sink, Action<string>? report)
{
    public ReferenceFramingProfile Profile { get; } = profile;
    public Guid ConnectionId { get; } = Guid.NewGuid();
    public TransportFrameReader Reader { get; } = new(stream, profile.MaximumFrameBytes, profile.FrameTimeout);

    public TransportEvidence CreateEvidence(
        Guid transfer, int ordinal, TransportEvidenceKind kind, byte[] bytes, string? sourceId, string? issue) =>
        new(Profile.Protocol, ConnectionId, transfer, ordinal, DateTimeOffset.UtcNow, kind, bytes, sourceId, issue);

    public ValueTask<EvidenceCommitStatus> CommitAsync(
        Guid transfer, int ordinal, TransportEvidenceKind kind, byte[] bytes, string? sourceId, string? issue,
        CancellationToken cancellationToken) =>
        CommitAsync(CreateEvidence(transfer, ordinal, kind, bytes, sourceId, issue), cancellationToken);

    public async ValueTask<EvidenceCommitStatus> CommitAsync(TransportEvidence observation, CancellationToken cancellationToken)
    {
        if (observation.IssueCode is { } issue)
        {
            report?.Invoke(issue);
        }

        try
        {
            var result = await sink.CommitAsync(observation, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (result == EvidenceCommitStatus.Unavailable)
            {
                report?.Invoke("TRANSPORT_JOURNAL_UNAVAILABLE");
            }

            return result;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            report?.Invoke("TRANSPORT_JOURNAL_UNAVAILABLE");
            return EvidenceCommitStatus.Unavailable;
        }
    }

    public async ValueTask SendReplyAsync(ReadOnlyMemory<byte> bytes, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(Profile.FrameTimeout);
        try
        {
            await stream.WriteAsync(bytes, deadline.Token);
            await stream.FlushAsync(deadline.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("The reference transport acknowledgement timed out.");
        }
    }

    public static bool IsDurable(EvidenceCommitStatus status) =>
        status is EvidenceCommitStatus.Committed or EvidenceCommitStatus.ExactReplay;
}

internal sealed record TransportFrame(byte[] Bytes, string? Issue);

internal sealed class TransportFrameReader(Stream stream, int maximumFrameBytes, TimeSpan frameTimeout)
{
    private readonly byte[] incoming = new byte[4096];
    private readonly byte[] frame = new byte[maximumFrameBytes];
    private int available;
    private int offset;

    public async ValueTask<byte?> ReadByteAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (offset == available)
        {
            available = await stream.ReadAsync(incoming, cancellationToken);
            offset = 0;
            if (available == 0)
            {
                return null;
            }
        }

        return incoming[offset++];
    }

    public async ValueTask<TransportFrame> ReadFrameAsync(
        byte first, ReadOnlyMemory<byte> terminator, int? fixedLength, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(frameTimeout);
        var length = 0;
        byte? current = first;
        try
        {
            while (current is { } value)
            {
                frame[length++] = value;
                var received = frame.AsSpan(0, length);
                if (fixedLength is { } expected ? length == expected : received.EndsWith(terminator.Span))
                {
                    return new TransportFrame(received.ToArray(), null);
                }

                if (length == frame.Length)
                {
                    return new TransportFrame(received.ToArray(), "FRAME_TOO_LONG");
                }

                current = await ReadByteAsync(deadline.Token);
            }

            return new TransportFrame(frame[..length], "PARTIAL_DISCONNECT");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new TransportFrame(frame[..length], "PARTIAL_TIMEOUT");
        }
        catch (IOException)
        {
            return new TransportFrame(frame[..length], "PARTIAL_DISCONNECT");
        }
    }

    public async ValueTask<(byte? Value, string? Issue)> ReadControlAsync(bool activeTransfer, CancellationToken cancellationToken)
    {
        if (!activeTransfer)
        {
            return (await ReadByteAsync(cancellationToken), null);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(frameTimeout);
        try
        {
            var control = await ReadByteAsync(timeout.Token);
            return control is null ? (null, "TRANSFER_DISCONNECTED") : (control, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, "TRANSFER_TIMEOUT");
        }
        catch (IOException)
        {
            return (null, "TRANSFER_DISCONNECTED");
        }
    }
}
