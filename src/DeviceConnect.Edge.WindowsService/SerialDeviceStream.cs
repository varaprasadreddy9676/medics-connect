using System.Buffers;
using System.IO.Ports;
using DeviceConnect.Edge.Core;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class SerialDeviceStream : Stream
{
    private readonly SerialPort port;

    private SerialDeviceStream(SerialPort port) => this.port = port;

    public static SerialDeviceStream Open(SerialSettings settings)
    {
        var port = new SerialPort(settings.PortName, settings.BaudRate, (Parity)settings.Parity, settings.DataBits, (StopBits)settings.StopBits)
        {
            ReadTimeout = 250,
            WriteTimeout = 1000,
            Handshake = Handshake.None,
            DtrEnable = false,
            RtsEnable = false
        };
        try
        {
            port.Open();
            return new SerialDeviceStream(port);
        }
        catch
        {
            port.Dispose();
            throw;
        }
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => port.Read(buffer, offset, count);
    public override void Write(byte[] buffer, int offset, int count) => port.Write(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
            return ValueTask.FromResult(0);

        // Windows serial reads are polled at a bounded timeout so service cancellation leaves no orphaned read.
        return new ValueTask<int>(Task.Run(() =>
        {
            var rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
            try
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        var count = port.Read(rented, 0, buffer.Length);
                        rented.AsSpan(0, count).CopyTo(buffer.Span);
                        return count;
                    }
                    catch (TimeoutException)
                    {
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented, clearArray: true);
            }
        }, cancellationToken));
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        new(Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
            try
            {
                buffer.Span.CopyTo(rented);
                port.Write(rented, 0, buffer.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented, clearArray: true);
            }
        }, cancellationToken));

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            port.Dispose();
        base.Dispose(disposing);
    }
}
