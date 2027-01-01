using System.Security.Cryptography;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Core.Transport;

public sealed class ReferenceReadyFileSession
{
    private readonly ReadyFileInbox inbox;
    private readonly ICompletedFileSink sink;

    public ReferenceReadyFileSession(string directory, EdgeJournal journal, Guid physicalSessionId,
        Func<bool> permitReceive)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(permitReceive);
        if (physicalSessionId == Guid.Empty)
            throw new ArgumentException("A verified file session requires a physical session ID.", nameof(physicalSessionId));

        inbox = new ReadyFileInbox(directory, SimulatorLine.MaximumBytes);
        sink = new JournalFileSink(journal, physicalSessionId, permitReceive);
    }

    public Task<ReadyFileOutcome> ReceiveAsync(Guid artifactId, CancellationToken cancellationToken) =>
        inbox.ReceiveLineAsync(artifactId, sink, cancellationToken);

    public IEnumerable<Guid?> EnumerateCandidates() => inbox.EnumerateCandidates();

    private sealed class JournalFileSink(EdgeJournal journal, Guid epoch, Func<bool> permitReceive) : ICompletedFileSink
    {
        public ValueTask<ICompletedFileStaging> BeginAsync(CompletedFileEvidence evidence, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!permitReceive())
                throw new UnauthorizedAccessException("File receive ownership is unavailable.");

            return ValueTask.FromResult<ICompletedFileStaging>(new Stage(evidence, journal, epoch, permitReceive));
        }
    }

    private sealed class Stage(CompletedFileEvidence expected, EdgeJournal journal, Guid epoch, Func<bool> permitReceive)
        : ICompletedFileStaging
    {
        private readonly MemoryStream buffer = new(checked((int)expected.ByteLength));

        public Stream WritableEvidence => buffer;

        public ValueTask<EvidenceCommitStatus> CommitAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!permitReceive())
                return ValueTask.FromResult(EvidenceCommitStatus.Unavailable);

            var bytes = buffer.GetBuffer().AsSpan(0, checked((int)buffer.Length));
            if (bytes.Length != expected.ByteLength || WireJson.Sha256(bytes) != expected.Sha256 ||
                bytes[^1] != (byte)'\n' || bytes[..^1].Contains((byte)'\n') ||
                SimulatorLine.ReadMessageId(bytes) is null)
                return ValueTask.FromResult(EvidenceCommitStatus.Refused);

            var result = journal.CaptureReadyFile(bytes, epoch, expected.ArtifactId);
            return ValueTask.FromResult(result.ErrorCode switch
            {
                null when result.ExactReplay => EvidenceCommitStatus.ExactReplay,
                null when result.RawId is not null => EvidenceCommitStatus.Committed,
                "STORAGE" => EvidenceCommitStatus.Unavailable,
                _ => EvidenceCommitStatus.Refused,
            });
        }

        public ValueTask DisposeAsync()
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
            return buffer.DisposeAsync();
        }
    }
}
