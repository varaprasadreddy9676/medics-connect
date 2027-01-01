using System.Net;
using System.Net.Sockets;

namespace DeviceConnect.Edge.Core.Transport;

public static class ApprovedTcpTransport
{
    public static async Task ConnectOnceAsync(IPEndPoint approvedRemote, ReferenceFramingProfile profile,
        ITransportEvidenceSink sink, Action<string>? report, CancellationToken cancellationToken)
    {
        Validate(approvedRemote);
        using var client = new TcpClient(approvedRemote.AddressFamily) { NoDelay = true };
        using (var setup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            setup.CancelAfter(TimeSpan.FromSeconds(5));
            await client.ConnectAsync(approvedRemote, setup.Token);
        }

        await using var stream = client.GetStream();
        await FramedTransportSession.RunAsync(stream, profile, sink, report, cancellationToken);
    }

    public static async Task AcceptAsync(IPEndPoint approvedBind, IPAddress approvedPeer, ReferenceFramingProfile profile,
        ITransportEvidenceSink sink, Action<string>? report, CancellationToken cancellationToken)
    {
        Validate(approvedBind);
        ArgumentNullException.ThrowIfNull(approvedPeer);
        if (!IPAddress.IsLoopback(approvedPeer) || approvedPeer.AddressFamily != approvedBind.AddressFamily)
        {
            throw new ArgumentException("The reference listener permits one explicitly configured loopback address.",
                nameof(approvedPeer));
        }

        using var listener = new TcpListener(approvedBind);
        listener.Start(backlog: 2);
        while (!cancellationToken.IsCancellationRequested)
        {
            using var accepted = await listener.AcceptTcpClientAsync(cancellationToken);
            if (accepted.Client.RemoteEndPoint is not IPEndPoint peer || !peer.Address.Equals(approvedPeer))
            {
                report?.Invoke("REFERENCE_TCP_PEER_REFUSED");
                continue;
            }

            accepted.NoDelay = true;
            await using var stream = accepted.GetStream();
            try
            {
                await FramedTransportSession.RunAsync(stream, profile, sink, report, cancellationToken);
            }
            catch (IOException)
            {
                report?.Invoke("REFERENCE_TCP_SESSION_LOST");
            }
        }
    }

    private static void Validate(IPEndPoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.Port == 0 || !IPAddress.IsLoopback(endpoint.Address))
        {
            throw new ArgumentException("The reference TCP adapter only opens approved fixed loopback endpoints.", nameof(endpoint));
        }
    }
}
