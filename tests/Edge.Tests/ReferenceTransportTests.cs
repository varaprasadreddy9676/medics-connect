using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DeviceConnect.Edge.Core.Transport;
using Xunit;

namespace DeviceConnect.Edge.Tests;

public sealed class ReferenceTransportTests
{
    private static readonly TimeSpan FrameTimeout = TimeSpan.FromMilliseconds(250);

    [Fact]
    public async Task DelimitedAndFixedFramingPreserveSplitAndCoalescedPayloads()
    {
        var sink = new RecordingSink();
        using var bytes = new ScriptedStream(["FIRST\r"u8.ToArray(), "\nSECOND\r\n"u8.ToArray()]);
        await FramedTransportSession.RunAsync(bytes,
            new ReferenceFramingProfile(ReferenceProtocol.Delimited, 64, FrameTimeout, "\r\n"u8.ToArray()),
            sink, null, CancellationToken.None);
        Assert.Equal(["FIRST\r\n", "SECOND\r\n"], sink.Evidence.Select(item => Encoding.ASCII.GetString(item.WireBytes.Span)));
        Assert.Empty(bytes.Replies);

        sink.Evidence.Clear();
        using var fixedBytes = new ScriptedStream([[0x00, 0xff], [0x05, 0x06, 0x07, 0x08]]);
        await FramedTransportSession.RunAsync(fixedBytes, new ReferenceFramingProfile(ReferenceProtocol.FixedLength,
            8, FrameTimeout, FixedLength: 3), sink, null, CancellationToken.None);
        Assert.Equal(new byte[] { 0x00, 0xff, 0x05 }, sink.Evidence[0].WireBytes.ToArray());
        Assert.Equal(new byte[] { 0x06, 0x07, 0x08 }, sink.Evidence[1].WireBytes.ToArray());
    }

    [Fact]
    public async Task PartialFrameTimeoutPreservesBoundedEvidenceWithoutAck()
    {
        var sink = new RecordingSink();
        using var bytes = new ScriptedStream([[0x0b, (byte)'M', (byte)'S']], blockAfterInput: true);
        await FramedTransportSession.RunAsync(bytes, Profile(ReferenceProtocol.Hl7Mllp251),
            sink, null, CancellationToken.None);

        var partial = Assert.Single(sink.Evidence);
        Assert.Equal(TransportEvidenceKind.Incomplete, partial.Kind);
        Assert.Equal("PARTIAL_TIMEOUT", partial.IssueCode);
        Assert.Equal(new byte[] { 0x0b, (byte)'M', (byte)'S' }, partial.WireBytes.ToArray());
        Assert.Empty(bytes.Replies);
    }

    [Fact]
    public async Task MllpOnlyWritesPositiveAckAfterCommitAndPreservesExactWireBytes()
    {
        var first = Hl7("SYNTH-0001");
        var second = Hl7("SYNTH-0002");
        var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sink = new RecordingSink(async (evidence, token) =>
        {
            if (evidence.SourceMessageId == "SYNTH-0001")
            {
                entered.TrySetResult();
                await barrier.Task.WaitAsync(token);
            }

            return EvidenceCommitStatus.Committed;
        });
        using var stream = new ScriptedStream([first[..5], [..first[5..], ..second]]);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var suspended = FramedTransportSession.RunAsync(stream, Profile(ReferenceProtocol.Hl7Mllp251),
            sink, null, timeout.Token);

        await entered.Task.WaitAsync(timeout.Token);
        Assert.Empty(stream.Replies);
        barrier.SetResult();
        await suspended;

        Assert.Equal(2, sink.Evidence.Count);
        Assert.Equal(first, sink.Evidence[0].WireBytes.ToArray());
        Assert.Equal(second, sink.Evidence[1].WireBytes.ToArray());
        Assert.Equal("SYNTH-0001", sink.Evidence[0].SourceMessageId);
        Assert.Contains("\rMSA|AA|SYNTH-0001\r", Encoding.ASCII.GetString(stream.Replies[0]));
        Assert.Contains("\rMSA|AA|SYNTH-0002\r", Encoding.ASCII.GetString(stream.Replies[1]));
    }

    [Fact]
    public async Task MllpStorageRefusalAndUnknownVariantCannotProducePositiveAck()
    {
        var sink = new RecordingSink((_, _) => ValueTask.FromResult(EvidenceCommitStatus.Unavailable));
        using var storageRefused = new ScriptedStream([Hl7("SYNTH-0003")]);
        await FramedTransportSession.RunAsync(storageRefused, Profile(ReferenceProtocol.Hl7Mllp251),
            sink, null, CancellationToken.None);
        Assert.Contains("MSA|AE|SYNTH-0003\r", Encoding.ASCII.GetString(Assert.Single(storageRefused.Replies)));

        sink.Evidence.Clear();
        using var unknownVariant = new ScriptedStream([Hl7("SYNTH-0004", version: "2.6")]);
        await FramedTransportSession.RunAsync(unknownVariant, Profile(ReferenceProtocol.Hl7Mllp251),
            sink, null, CancellationToken.None);
        Assert.Equal("MLLP_UNSUPPORTED_VARIANT", Assert.Single(sink.Evidence).IssueCode);
        Assert.Contains("MSA|AR|SYNTH-0004\r", Encoding.ASCII.GetString(Assert.Single(unknownVariant.Replies)));
    }

    [Fact]
    public async Task AstmValidatesChecksumSequenceReplayAndCompleteTransferBoundaries()
    {
        var first = AstmFrame(1, "H|SYNTHETIC\r", final: false);
        var final = AstmFrame(2, "L|1\r", final: true);
        var invalid = (byte[])first.Clone();
        invalid[^4] = invalid[^4] == (byte)'0' ? (byte)'1' : (byte)'0';
        var wrongSequence = AstmFrame(3, "X|OUT-OF-ORDER\r", final: false);
        using var stream = new ScriptedStream([[0x05, ..invalid[..4]],
            [..invalid[4..], ..first, ..first, ..wrongSequence, ..final, 0x04]]);
        var sink = new RecordingSink();
        await FramedTransportSession.RunAsync(stream, Profile(ReferenceProtocol.AstmReference),
            sink, null, CancellationToken.None);

        Assert.Equal(new byte[] { 0x06, 0x15, 0x06, 0x06, 0x15, 0x06 },
            stream.Replies.SelectMany(reply => reply).ToArray());
        Assert.Equal([TransportEvidenceKind.TransferStarted, TransportEvidenceKind.Rejected,
            TransportEvidenceKind.TransferFragment, TransportEvidenceKind.Rejected,
            TransportEvidenceKind.TransferFragment, TransportEvidenceKind.TransferCompleted],
            sink.Evidence.Select(item => item.Kind));
        Assert.Equal("ASTM_CHECKSUM_MISMATCH", sink.Evidence[1].IssueCode);
        Assert.Equal("ASTM_FRAME_SEQUENCE", sink.Evidence[3].IssueCode);
        Assert.Equal(first, sink.Evidence[2].WireBytes.ToArray());
        Assert.Equal(final, sink.Evidence[4].WireBytes.ToArray());
        Assert.Single(sink.Evidence.Select(item => item.TransferId).Distinct());
    }

    [Fact]
    public async Task AstmStartMayAcknowledgeReadinessButUnpersistedDataOnlyGetsNak()
    {
        using var stream = new ScriptedStream([[0x05, ..AstmFrame(1, "R|SYNTHETIC\r", final: true), 0x04]]);
        var sink = new RecordingSink((evidence, _) => ValueTask.FromResult(
            evidence.Kind == TransportEvidenceKind.TransferFragment ? EvidenceCommitStatus.Unavailable : EvidenceCommitStatus.Committed));
        await FramedTransportSession.RunAsync(stream, Profile(ReferenceProtocol.AstmReference),
            sink, null, CancellationToken.None);
        Assert.Equal(new byte[] { 0x06, 0x15 }, stream.Replies.SelectMany(reply => reply).ToArray());
        Assert.DoesNotContain(sink.Evidence, item => item.Kind == TransportEvidenceKind.TransferCompleted);
    }

    [Fact]
    public async Task AstmRepeatCannotAckAfterHostRevokesAuthorization()
    {
        var frame = AstmFrame(1, "R|SYNTHETIC\r", final: true);
        using var stream = new ScriptedStream([[0x05, ..frame, ..frame, 0x04]]);
        var fragmentCalls = 0;
        var sink = new RecordingSink((item, _) => ValueTask.FromResult(
            item.Kind == TransportEvidenceKind.TransferFragment && ++fragmentCalls > 1
                ? EvidenceCommitStatus.Refused : EvidenceCommitStatus.Committed));
        await FramedTransportSession.RunAsync(stream, Profile(ReferenceProtocol.AstmReference),
            sink, null, CancellationToken.None);
        Assert.Equal(new byte[] { 0x06, 0x06, 0x15 }, stream.Replies.SelectMany(reply => reply).ToArray());
        Assert.Equal(2, fragmentCalls);
        Assert.DoesNotContain(sink.Evidence, item => item.Kind == TransportEvidenceKind.TransferCompleted);
    }

    [Fact]
    public async Task RealApprovedTcpClientFeedsCompleteWireBytesAcrossSocket()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var remote = Assert.IsType<IPEndPoint>(listener.LocalEndpoint);
        var sink = new RecordingSink();
        var receive = ApprovedTcpTransport.ConnectOnceAsync(remote,
            new ReferenceFramingProfile(ReferenceProtocol.Delimited, 128, FrameTimeout, "\n"u8.ToArray()),
            sink, null, timeout.Token);
        using (var source = await listener.AcceptTcpClientAsync(timeout.Token))
        {
            await using var stream = source.GetStream();
            await stream.WriteAsync("SYNTHETIC\n"u8.ToArray(), timeout.Token);
        }

        await receive;
        Assert.Equal("SYNTHETIC\n"u8.ToArray(), Assert.Single(sink.Evidence).WireBytes.ToArray());
    }

    [Fact]
    public async Task ApprovedTcpListenerReceivesFromConfiguredLoopbackPeer()
    {
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        var endpoint = Assert.IsType<IPEndPoint>(reservation.LocalEndpoint);
        reservation.Stop();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var recorded = new TaskCompletionSource<TransportEvidence>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sink = new RecordingSink((evidence, _) =>
        {
            recorded.TrySetResult(evidence);
            return ValueTask.FromResult(EvidenceCommitStatus.Committed);
        });
        var run = ApprovedTcpTransport.AcceptAsync(endpoint, IPAddress.Loopback,
            new ReferenceFramingProfile(ReferenceProtocol.Delimited, 128, FrameTimeout, "\n"u8.ToArray()),
            sink, null, timeout.Token);
        using (var source = new TcpClient(AddressFamily.InterNetwork))
        {
            await source.ConnectAsync(endpoint, timeout.Token);
            await using var stream = source.GetStream();
            await stream.WriteAsync("SYNTHETIC-TCP-LISTENER\n"u8.ToArray(), timeout.Token);
            var observation = await recorded.Task.WaitAsync(timeout.Token);
            Assert.Equal("SYNTHETIC-TCP-LISTENER\n"u8.ToArray(), observation.WireBytes.ToArray());
        }

        await timeout.CancelAsync();
        try
        {
            await run;
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
        }
    }

    private static ReferenceFramingProfile Profile(ReferenceProtocol protocol) => new(protocol, 4096, FrameTimeout);

    private static byte[] Hl7(string control, string version = "2.5.1") =>
        [0x0b, ..Encoding.ASCII.GetBytes(
            $"MSH|^~\\&|LAB_SIM|REFERENCE|DEVICE|SITE|20270101030000+0000||ORU^R01^ORU_R01|{control}|T|{version}\r" +
            "OBX|1|ST|SYNTH^fixture||1.00\r"), 0x1c, 0x0d];

    private static byte[] AstmFrame(int number, string payload, bool final)
    {
        byte[] body = [checked((byte)('0' + number)), ..Encoding.ASCII.GetBytes(payload), final ? (byte)0x03 : (byte)0x17];
        var check = (body.Sum(value => (int)value) % 256).ToString("X2", CultureInfo.InvariantCulture);
        return [0x02, ..body, ..Encoding.ASCII.GetBytes(check), 0x0d, 0x0a];
    }

    private sealed class RecordingSink(
        Func<TransportEvidence, CancellationToken, ValueTask<EvidenceCommitStatus>>? accept = null) : ITransportEvidenceSink
    {
        public List<TransportEvidence> Evidence { get; } = [];

        public ValueTask<EvidenceCommitStatus> CommitAsync(TransportEvidence evidence, CancellationToken cancellationToken)
        {
            var replay = Evidence.Contains(evidence);
            if (!replay)
            {
                Evidence.Add(evidence);
            }

            return accept is null ? ValueTask.FromResult(replay ? EvidenceCommitStatus.ExactReplay : EvidenceCommitStatus.Committed)
                : accept(evidence, cancellationToken);
        }
    }

    private sealed class ScriptedStream(byte[][] chunks, bool blockAfterInput = false) : Stream
    {
        private int chunk;
        private int offset;
        public List<byte[]> Replies { get; } = [];
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (chunk == chunks.Length)
            {
                if (blockAfterInput)
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                }

                return 0;
            }

            var current = chunks[chunk].AsMemory(offset);
            var length = Math.Min(current.Length, buffer.Length);
            current[..length].CopyTo(buffer);
            offset += length;
            if (offset == chunks[chunk].Length)
            {
                chunk++;
                offset = 0;
            }

            return length;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Replies.Add(buffer.ToArray());
            return ValueTask.CompletedTask;
        }
    }
}
