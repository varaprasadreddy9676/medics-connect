using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DeviceConnect.Contracts;

namespace DeviceConnect.Artifacts;

public enum ArtifactScanDecision
{
    TemporarilyUnavailable,
    Clean,
    Blocked,
    IntegrityFailure,
    MissingObject,
}

public interface IArtifactScanner
{
    Task<ArtifactScanDecision> ScanAsync(Stream content, long exactByteLength, CancellationToken cancellationToken);
}

public sealed class ClamAvArtifactScanner : IArtifactScanner
{
    private readonly EndPoint endpoint;

    public ClamAvArtifactScanner(EndPoint configuredPrivateEndpoint)
    {
        if (configuredPrivateEndpoint is not UnixDomainSocketEndPoint &&
            (configuredPrivateEndpoint is not IPEndPoint ip || !IPAddress.IsLoopback(ip.Address) || ip.Port == 0))
        {
            throw new ArgumentException("The artifact scanner requires its own private local endpoint.");
        }

        endpoint = configuredPrivateEndpoint;
    }

    public async Task<ArtifactScanDecision> ScanAsync(
        Stream content, long exactByteLength, CancellationToken cancellationToken)
    {
        if (exactByteLength is < 1 or > ArtifactV2.MaxBytes)
        {
            return ArtifactScanDecision.IntegrityFailure;
        }

        using var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Unspecified);
        await socket.ConnectAsync(endpoint, cancellationToken);
        await using var session = new NetworkStream(socket, ownsSocket: false);
        await session.WriteAsync("zINSTREAM\0"u8.ToArray(), cancellationToken);

        var chunk = new byte[64 * 1024];
        var frame = new byte[4];
        long scanned = 0;
        while (await content.ReadAsync(chunk, cancellationToken) is > 0 and var count)
        {
            scanned += count;
            if (scanned > exactByteLength)
            {
                return ArtifactScanDecision.IntegrityFailure;
            }

            BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)count);
            await session.WriteAsync(frame, cancellationToken);
            await session.WriteAsync(chunk.AsMemory(0, count), cancellationToken);
        }

        if (scanned != exactByteLength)
        {
            return ArtifactScanDecision.IntegrityFailure;
        }

        Array.Clear(frame);
        await session.WriteAsync(frame, cancellationToken);

        var verdict = new byte[1024];
        for (var offset = 0; offset < verdict.Length;)
        {
            var read = await session.ReadAsync(verdict.AsMemory(offset), cancellationToken);
            if (read == 0)
            {
                return ArtifactScanDecision.TemporarilyUnavailable;
            }

            var end = verdict.AsSpan(offset, read).IndexOf((byte)0);
            if (end >= 0)
            {
                var line = Encoding.ASCII.GetString(verdict.AsSpan(0, offset + end));
                if (line == "stream: OK")
                {
                    return ArtifactScanDecision.Clean;
                }

                return line.StartsWith("stream: ", StringComparison.Ordinal) && line.EndsWith(" FOUND", StringComparison.Ordinal)
                    ? ArtifactScanDecision.Blocked : ArtifactScanDecision.TemporarilyUnavailable;
            }

            offset += read;
        }

        return ArtifactScanDecision.TemporarilyUnavailable;
    }
}
