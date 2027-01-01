namespace DeviceConnect.Edge.Core.Transport;

public enum ReferenceProtocol
{
    Delimited,
    FixedLength,
    Hl7Mllp251,
    AstmReference,
}

public sealed record ReferenceFramingProfile(
    ReferenceProtocol Protocol,
    int MaximumFrameBytes,
    TimeSpan FrameTimeout,
    ReadOnlyMemory<byte> Delimiter = default,
    int? FixedLength = null)
{
    internal void Validate()
    {
        if (!Enum.IsDefined(Protocol) || MaximumFrameBytes is < 8 or > 65_536 ||
            FrameTimeout < TimeSpan.FromMilliseconds(100) || FrameTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentException("The framing profile exceeds the reference transport bounds.");
        }

        if (Protocol == ReferenceProtocol.Delimited)
        {
            if (Delimiter.Length is < 1 or > 8 || FixedLength.HasValue)
            {
                throw new ArgumentException("Delimited framing requires one exact terminator.");
            }
        }
        else if (Protocol == ReferenceProtocol.FixedLength)
        {
            if (FixedLength is not { } length || length < 1 || length > MaximumFrameBytes || !Delimiter.IsEmpty)
            {
                throw new ArgumentException("Fixed framing requires one exact frame length.");
            }
        }
        else if (!Delimiter.IsEmpty || FixedLength.HasValue)
        {
            throw new ArgumentException("The selected wire protocol declares its own framing.");
        }
    }
}

public enum TransportEvidenceKind
{
    CompleteFrame,
    TransferStarted,
    TransferFragment,
    TransferCompleted,
    Rejected,
    Incomplete,
}

public sealed record TransportEvidence(
    ReferenceProtocol Protocol,
    Guid ConnectionId,
    Guid TransferId,
    int Ordinal,
    DateTimeOffset ObservedAtUtc,
    TransportEvidenceKind Kind,
    ReadOnlyMemory<byte> WireBytes,
    string? SourceMessageId,
    string? IssueCode);

public enum EvidenceCommitStatus
{
    Unavailable,
    Committed,
    ExactReplay,
    Refused,
}

public interface ITransportEvidenceSink
{
    // Success means current authorization and durable commit of this exact identity and bytes.
    // A previously committed observation can be presented again to authorize a repeated ACK.
    ValueTask<EvidenceCommitStatus> CommitAsync(TransportEvidence evidence, CancellationToken cancellationToken);
}
