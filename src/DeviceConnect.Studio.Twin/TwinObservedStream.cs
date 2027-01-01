using System.Threading.Channels;

namespace DeviceConnect.Studio.Twin;

internal sealed class TwinObservedStream(Stream inner) : Stream
{
    private readonly Channel<bool> _reads = Channel.CreateBounded<bool>(new BoundedChannelOptions(1)
    {
        FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true, SingleWriter = true
    });
    private int _bytesRead;

    internal int BytesRead => Volatile.Read(ref _bytesRead);

    internal async Task<bool> WaitUntilReadAsync(int bytes, CancellationToken ct)
    {
        while (BytesRead < bytes && await _reads.Reader.WaitToReadAsync(ct))
            _reads.Reader.TryRead(out _);
        return BytesRead >= bytes;
    }

    internal void EndReads() => _reads.Writer.TryComplete();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var count = await inner.ReadAsync(buffer, cancellationToken);
        if (count > 0)
        {
            Interlocked.Add(ref _bytesRead, count);
            _reads.Writer.TryWrite(true);
        }
        return count;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.WriteAsync(buffer, cancellationToken);
    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
    public override bool CanRead => inner.CanRead;
    public override bool CanWrite => inner.CanWrite;
    public override bool CanSeek => false;
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Flush() => throw new NotSupportedException();
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override ValueTask DisposeAsync() => inner.DisposeAsync();
}
