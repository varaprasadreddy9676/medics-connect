using System.Diagnostics;
using System.Text;

namespace DeviceConnect.Edge.Core;

public static class ReferenceDeviceSession
{
    public static Task RunAsync(
        Stream stream,
        EdgeJournal journal,
        TimeSpan partialFrameTimeout,
        Action<string>? report,
        CancellationToken cancellationToken) =>
        RunAsync(stream, journal, partialFrameTimeout, report, cancellationToken,
            Guid.NewGuid(), static () => true, static _ => true);

    public static async Task RunAsync(
        Stream stream,
        EdgeJournal journal,
        TimeSpan partialFrameTimeout,
        Action<string>? report,
        CancellationToken cancellationToken,
        Guid epoch,
        Func<bool> permitReceive,
        Func<Guid, bool> permitAck)
    {
        if (partialFrameTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(partialFrameTimeout));
        }

        var frame = new byte[SimulatorLine.MaximumBytes];
        var input = new byte[SimulatorLine.MaximumBytes];
        var startedAt = 0L;
        var frameLength = 0;
        while (true)
        {
            if (!permitReceive())
                return;

            int read;
            try
            {
                if (frameLength == 0)
                {
                    read = await stream.ReadAsync(input, cancellationToken);
                }
                else
                {
                    var remaining = partialFrameTimeout - Stopwatch.GetElapsedTime(startedAt);
                    if (remaining <= TimeSpan.Zero)
                    {
                        Incomplete("PARTIAL_TIMEOUT");
                        return;
                    }

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeout.CancelAfter(remaining);
                    read = await stream.ReadAsync(input, timeout.Token);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && frameLength > 0)
            {
                Incomplete("PARTIAL_TIMEOUT");
                return;
            }
            catch (IOException) when (frameLength > 0)
            {
                Incomplete("PARTIAL_DISCONNECT");
                throw;
            }

            if (read == 0)
            {
                if (frameLength != 0)
                {
                    Incomplete("PARTIAL_DISCONNECT");
                }

                return;
            }

            for (var i = 0; i < read; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (frameLength == 0)
                {
                    startedAt = Stopwatch.GetTimestamp();
                }

                if (frameLength == frame.Length)
                {
                    Incomplete("FRAME_TOO_LONG");
                    if (permitReceive())
                        await WriteReplyAsync("NAK||BAD_FRAME\n");
                    return;
                }

                frame[frameLength++] = input[i];
                if (input[i] != (byte)'\n')
                {
                    continue;
                }

                if (!permitReceive())
                    return;

                var capture = journal.Capture(frame.AsSpan(0, frameLength), epoch);
                if (capture.ErrorCode is not null)
                {
                    report?.Invoke(capture.ErrorCode);
                }

                var mayReply = capture.Reply.StartsWith("ACK|", StringComparison.Ordinal)
                    ? capture.RawId is { } raw && permitAck(raw)
                    : permitReceive();
                if (!mayReply)
                    return;
                await WriteReplyAsync(capture.Reply);
                frameLength = 0;
                if (capture.ErrorCode == "STORAGE")
                {
                    return;
                }
            }
        }

        void Incomplete(string reason)
        {
            if (!permitReceive())
                return;
            var saved = journal.RecordIncomplete(frame.AsSpan(0, frameLength), epoch, reason);
            report?.Invoke(saved ? reason : "STORAGE");
        }

        async Task WriteReplyAsync(string reply)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), cancellationToken);
            await stream.FlushAsync(cancellationToken);
        }
    }
}
