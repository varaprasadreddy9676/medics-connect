using System.Diagnostics;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Capture;

internal sealed record CaptureWireRead(byte[]? Bytes, string? Issue = null, bool Closed = false);

internal sealed class CaptureLineReader(Stream stream)
{
    private static readonly TimeSpan FrameDeadline = TimeSpan.FromSeconds(2);
    private readonly byte[] chunk = new byte[4096];
    private readonly byte[] frame = new byte[ReferenceCaptureFrameV2.MaximumBytes];
    private int remaining;
    private int offset;
    private int collected;
    private long started;

    public async Task<CaptureWireRead> ReadAsync(TimeSpan window, CancellationToken cancellationToken)
    {
        var call = Stopwatch.GetTimestamp();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (collected == frame.Length)
            {
                return Finish("FRAME_TOO_LONG", closed: true);
            }

            var frameLeft = collected == 0 ? FrameDeadline : FrameDeadline - Stopwatch.GetElapsedTime(started);
            if (frameLeft <= TimeSpan.Zero)
            {
                return Finish("PARTIAL_TIMEOUT", closed: true);
            }

            var callLeft = window - Stopwatch.GetElapsedTime(call);
            if (callLeft <= TimeSpan.Zero)
            {
                return new CaptureWireRead(null);
            }

            if (remaining == 0)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(callLeft < frameLeft ? callLeft : frameLeft);
                try
                {
                    remaining = await stream.ReadAsync(chunk, timeout.Token);
                    offset = 0;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    return collected > 0 && Stopwatch.GetElapsedTime(started) >= FrameDeadline
                        ? Finish("PARTIAL_TIMEOUT", closed: true) : new CaptureWireRead(null);
                }
                catch (IOException)
                {
                    return Finish("PARTIAL_DISCONNECT", closed: true);
                }

                if (remaining == 0)
                {
                    return Finish("PARTIAL_DISCONNECT", closed: true);
                }
            }

            if (collected == 0)
            {
                started = Stopwatch.GetTimestamp();
            }

            var value = chunk[offset++];
            remaining--;
            frame[collected++] = value;
            if (value == (byte)'\n')
            {
                return Finish(null, closed: false);
            }
        }
    }

    private CaptureWireRead Finish(string? issue, bool closed)
    {
        var exact = collected > 0 ? frame[..collected] : null;
        collected = 0;
        return new CaptureWireRead(exact, issue, closed);
    }
}
