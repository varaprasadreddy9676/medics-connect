using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Core.Transport;
using Xunit;

namespace DeviceConnect.Edge.Tests;

public sealed class ReadyFileInboxTests : IDisposable
{
    private readonly string directory = CreateCanonicalTemporaryDirectory();

    [Fact]
    public async Task SourceIsIgnoredUntilIdentityBoundReadyMarkerAppears()
    {
        var id = Guid.NewGuid();
        var payload = Encoding.ASCII.GetBytes("SYNTHETIC 01 15.00\r\n");
        File.WriteAllBytes(Path.Combine(directory, $"{id:D}.txt"), payload);
        var inbox = new ReadyFileInbox(directory, 1024);
        var storage = new SyntheticSink();

        Assert.Empty(inbox.EnumerateReadyIds());
        Assert.Equal(ReadyFileState.NotReady, (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).State);
        Assert.Empty(storage.Commits);

        PublishMarker(id, "txt", payload.Length, WireJson.Sha256(payload));
        Assert.Equal(id, Assert.Single(inbox.EnumerateReadyIds()));
        Assert.Equal(ReadyFileState.Committed, (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).State);
        Assert.Equal(payload, storage.Commits[id]);
        Assert.Equal(ReadyFileState.ExactReplay, (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).State);
        Assert.Single(storage.Commits);
        Assert.True(File.Exists(Path.Combine(directory, $"{id:D}.txt")));
    }

    [Fact]
    public async Task ReferenceFileCommitsOriginalBytesOnceAndRefusesChangedMarkerIdentityAfterRestart()
    {
        var marker = Guid.NewGuid();
        var epoch = Guid.NewGuid();
        var lane = new LaneIdentity(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, Guid.NewGuid(),
            WireJson.Sha256("reference fixture profile"u8));
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var journalPath = Path.Combine(directory, "durable.db");
        var original = "DC1|MID=FILE-001|CTX=EXAMPLE|R=15.00|L=16.0\n"u8.ToArray();
        var permitCalls = 0;
        string rawId;
        using (var journal = new EdgeJournal(journalPath, lane, key, minimumFreeBytes: 0))
        {
            var session = new ReferenceReadyFileSession(directory, journal, epoch, () => ++permitCalls != 2);
            File.WriteAllBytes(Path.Combine(directory, $"{marker:D}.txt"), original);
            Assert.Equal(ReadyFileState.NotReady, (await session.ReceiveAsync(marker, CancellationToken.None)).State);
            PublishMarker(marker, "txt", original.Length, WireJson.Sha256("other"u8));
            Assert.Equal(ReadyFileState.Rejected, (await session.ReceiveAsync(marker, CancellationToken.None)).State);
            PublishMarker(marker, "txt", original.Length, WireJson.Sha256(original));
            Assert.Equal(ReadyFileState.StorageUnavailable, (await session.ReceiveAsync(marker, CancellationToken.None)).State);
            Assert.Null(journal.ReadPending());

            Assert.Equal(ReadyFileState.Committed, (await session.ReceiveAsync(marker, CancellationToken.None)).State);
            var pending = Assert.IsType<RawEnvelope>(journal.ReadPending());
            Assert.Equal(original, pending.DecodePayload());
            Assert.Equal(epoch.ToString("D"), pending.ConnectionEpoch);
            rawId = pending.RawId;
        }

        using var reopened = new EdgeJournal(journalPath, lane, key, minimumFreeBytes: 0);
        var newEpoch = new ReferenceReadyFileSession(directory, reopened, Guid.NewGuid(), () => true);
        Assert.Equal(ReadyFileState.ExactReplay, (await newEpoch.ReceiveAsync(marker, CancellationToken.None)).State);
        Publish(marker, "txt", "DC1|MID=DIFFERENT|CTX=EXAMPLE|R=15.00|L=16.0\n"u8.ToArray());
        Assert.Equal(ReadyFileState.Conflict, (await newEpoch.ReceiveAsync(marker, CancellationToken.None)).State);
        Assert.Equal(rawId, reopened.ReadPending()?.RawId);
        Assert.Equal(1, reopened.GetStatus().PendingCount);

        var pdf = Guid.NewGuid();
        Publish(pdf, "pdf", "%PDF-1.7\n"u8.ToArray());
        Assert.Equal(ReadyFileState.Rejected, (await newEpoch.ReceiveAsync(pdf, CancellationToken.None)).State);
        var multiple = Guid.NewGuid();
        Publish(multiple, "txt", original.Concat(original).ToArray());
        Assert.Equal(ReadyFileState.Conflict, (await newEpoch.ReceiveAsync(multiple, CancellationToken.None)).State);
        Assert.Equal(1, reopened.GetStatus().PendingCount);
    }

    [Theory]
    [InlineData("txt", "SYNTHETIC ORIGINAL\r\n", "text/plain")]
    [InlineData("csv", "metric,value\r\n\"comma,value\",15.00\r\n", "text/csv")]
    [InlineData("xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><sample value=\"16.00\"/>", "application/xml")]
    [InlineData("json", "{\"control\":\"ref-01\",\"exact\":\"16.00\"}", "application/json")]
    public async Task ApprovedStructuredFormatsRetainExactSourceBytes(string extension, string content, string media)
    {
        var id = Guid.NewGuid();
        var payload = Encoding.UTF8.GetBytes(content);
        Publish(id, extension, payload);
        var storage = new SyntheticSink();
        var outcome = await new ReadyFileInbox(directory, 1_048_576).ReceiveAsync(id, storage, CancellationToken.None);

        Assert.Equal(ReadyFileState.Committed, outcome.State);
        Assert.Equal(payload, storage.Commits[id]);
        Assert.Equal(media, Assert.Single(storage.Observed).MediaType);
    }

    [Theory]
    [InlineData("csv", "name,value\n\"unterminated,15\n")]
    [InlineData("xml", "<!DOCTYPE sample [<!ENTITY placeholder 'synthetic'>]><sample>&placeholder;</sample>")]
    [InlineData("json", "{\"exact\":\"15.00\",\"exact\":\"16.00\"}")]
    public async Task MalformedStructuredFilesCannotReachStagingSink(string extension, string content)
    {
        var id = Guid.NewGuid();
        Publish(id, extension, Encoding.UTF8.GetBytes(content));
        var storage = new SyntheticSink();
        var outcome = await new ReadyFileInbox(directory, 1_048_576).ReceiveAsync(id, storage, CancellationToken.None);

        Assert.Equal(ReadyFileState.Rejected, outcome.State);
        Assert.Equal("FILE_FORMAT_INVALID", outcome.IssueCode);
        Assert.Empty(storage.Observed);
    }

    [Fact]
    public async Task LargeArtifactHasNoCommitUntilEveryByteMatchesReadyMarker()
    {
        var id = Guid.NewGuid();
        var bytes = new byte[200_000];
        "%PDF-1.7\n"u8.CopyTo(bytes);
        var inbox = new ReadyFileInbox(directory, 300_000);
        var storage = new SyntheticSink();

        File.WriteAllBytes(Path.Combine(directory, $"{id:D}.pdf"), bytes);
        PublishMarker(id, "pdf", bytes.Length, new string('0', 64));
        var mismatched = await inbox.ReceiveAsync(id, storage, CancellationToken.None);
        Assert.Equal(ReadyFileState.Rejected, mismatched.State);
        Assert.Equal(1, storage.Aborted);
        Assert.Empty(storage.Commits);

        PublishMarker(id, "pdf", bytes.Length, WireJson.Sha256(bytes));
        var complete = await inbox.ReceiveAsync(id, storage, CancellationToken.None);
        Assert.Equal(ReadyFileState.Committed, complete.State);
        Assert.Equal(bytes, storage.Commits[id]);

        bytes[^1] = 0x0a;
        File.WriteAllBytes(Path.Combine(directory, $"{id:D}.pdf"), bytes);
        PublishMarker(id, "pdf", bytes.Length, WireJson.Sha256(bytes));
        var changed = await inbox.ReceiveAsync(id, storage, CancellationToken.None);
        Assert.Equal(ReadyFileState.Conflict, changed.State);
        Assert.Equal(0, storage.Commits[id][^1]);
    }

    [Fact]
    public async Task MissingPayloadAndNonFileCarrierFailClosed()
    {
        var id = Guid.NewGuid();
        byte[] content = "approved test\n"u8.ToArray();
        var inbox = new ReadyFileInbox(directory, 1024);
        var storage = new SyntheticSink();
        PublishMarker(id, "txt", content.Length, WireJson.Sha256(content));

        Assert.Equal("FILE_AWAITING_PAYLOAD", (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).IssueCode);
        Directory.CreateDirectory(Path.Combine(directory, $"{id:D}.txt"));

        Assert.Equal(ReadyFileState.Rejected, (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).State);
        Assert.Empty(storage.Observed);
    }

    [Fact]
    public async Task InvalidExtensionCannotSelectAnotherPath()
    {
        var id = Guid.NewGuid();
        var inbox = new ReadyFileInbox(directory, 1024);
        var storage = new SyntheticSink();
        PublishMarker(id, "../alternate", 3, new string('1', 64));

        Assert.Equal("FILE_TYPE_OR_SIZE_REFUSED", (await inbox.ReceiveAsync(id, storage, CancellationToken.None)).IssueCode);
        Assert.Empty(storage.Observed);
    }

    [Fact]
    public async Task UnapprovedLinkedCarrierCannotSelectAnUnrelatedSyntheticFile()
    {
        var id = Guid.NewGuid();
        var payload = Encoding.ASCII.GetBytes("unrelated synthetic marker\n");
        var unrelated = Path.Combine(directory, "unrelated.txt");
        File.WriteAllBytes(unrelated, payload);
        var carrier = Path.Combine(directory, $"{id:D}.txt");
        if (OperatingSystem.IsWindows())
        {
            Assert.True(CreateHardLink(carrier, unrelated, IntPtr.Zero));
        }
        else
        {
            File.CreateSymbolicLink(carrier, unrelated);
        }

        PublishMarker(id, "txt", payload.Length, WireJson.Sha256(payload));
        var storage = new SyntheticSink();

        var rejected = await new ReadyFileInbox(directory, 1024).ReceiveAsync(id, storage, CancellationToken.None);
        Assert.Equal(ReadyFileState.Rejected, rejected.State);
        Assert.Empty(storage.Observed);
    }

    private void Publish(Guid id, string extension, byte[] payload)
    {
        File.WriteAllBytes(Path.Combine(directory, $"{id:D}.{extension}"), payload);
        PublishMarker(id, extension, payload.Length, WireJson.Sha256(payload));
    }

    private void PublishMarker(Guid id, string extension, long byteLength, string sha256)
    {
        var partial = Path.Combine(directory, $"{id:D}.writing");
        File.WriteAllBytes(partial, JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = "1.0", artifactId = id.ToString("D"), extension, byteLength, sha256,
        }));
        File.Move(partial, Path.Combine(directory, $"{id:D}.dc-ready.json"), overwrite: true);
    }

    private static string CreateCanonicalTemporaryDirectory()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return Directory.CreateTempSubdirectory("dc-ready-file-").FullName;
        }

        var canonical = Path.Combine("/private/tmp", $"dc-ready-file-{Guid.NewGuid():N}");
        return Directory.CreateDirectory(canonical, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).FullName;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string newName, string existingName, IntPtr securityAttributes);

    public void Dispose() => Directory.Delete(directory, recursive: true);

    private sealed class SyntheticSink : ICompletedFileSink
    {
        public Dictionary<Guid, byte[]> Commits { get; } = [];
        public List<CompletedFileEvidence> Observed { get; } = [];
        public int Aborted { get; private set; }

        public ValueTask<ICompletedFileStaging> BeginAsync(CompletedFileEvidence evidence, CancellationToken cancellationToken)
        {
            Observed.Add(evidence);
            return ValueTask.FromResult<ICompletedFileStaging>(new Staging(this, evidence));
        }

        private sealed class Staging(SyntheticSink sink, CompletedFileEvidence evidence) : ICompletedFileStaging
        {
            private readonly MemoryStream bytes = new();
            private bool commitCalled;
            public Stream WritableEvidence => bytes;

            public ValueTask<EvidenceCommitStatus> CommitAsync(CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                commitCalled = true;
                var exact = bytes.ToArray();
                Assert.Equal(evidence.ByteLength, exact.LongLength);
                Assert.Equal(evidence.Sha256, WireJson.Sha256(exact));
                if (sink.Commits.TryGetValue(evidence.ArtifactId, out var previous))
                {
                    return ValueTask.FromResult(previous.AsSpan().SequenceEqual(exact)
                        ? EvidenceCommitStatus.ExactReplay : EvidenceCommitStatus.Refused);
                }

                sink.Commits.Add(evidence.ArtifactId, exact);
                return ValueTask.FromResult(EvidenceCommitStatus.Committed);
            }

            public ValueTask DisposeAsync()
            {
                if (!commitCalled)
                {
                    sink.Aborted++;
                }

                return bytes.DisposeAsync();
            }
        }
    }
}
