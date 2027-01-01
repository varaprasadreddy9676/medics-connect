using System.Net.Sockets;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Contracts.Capture.V2;
using Grpc.Net.Client;

namespace DeviceConnect.Plugin.CaptureSdk;

public sealed class CaptureParserClient : IDisposable
{
    private readonly GrpcChannel channel;
    private readonly CaptureParser.CaptureParserClient client;
    private readonly CaptureParserIdentity identity;
    private readonly SemaphoreSlim permits = new(CaptureProtocol.MaxConcurrency, CaptureProtocol.MaxConcurrency);

    public CaptureParserClient(string socketPath, CaptureParserIdentity identity)
    {
        if (OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(socketPath))
            throw new ArgumentException("An absolute Unix socket is required.", nameof(socketPath));

        this.identity = identity;
        var endpoint = new UnixDomainSocketEndPoint(socketPath);
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectCallback = async (_, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await socket.ConnectAsync(endpoint, cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        channel = GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
        {
            HttpHandler = handler,
            DisposeHttpClient = true,
            MaxReceiveMessageSize = CaptureProtocol.MaxWireBytes,
            MaxSendMessageSize = CaptureProtocol.MaxWireBytes
        });
        client = new CaptureParser.CaptureParserClient(channel);
    }

    public async Task VerifyAsync(CancellationToken cancellationToken = default)
    {
        var assertion = await client.HandshakeAsync(identity.Challenge(),
            deadline: DateTime.UtcNow + CaptureProtocol.HandshakeDeadline, cancellationToken: cancellationToken);
        identity.Verify(assertion);
    }

    public async Task<ParseReply> ParseAsync(ParseRequest input, ReferenceCaptureFrameV2 original,
        CancellationToken cancellationToken)
    {
        if (!CaptureProtocol.IsIntact(input) || input.MappingVersion != CaptureProtocol.MappingVersion)
            throw new CaptureParserProtocolException("CAPTURE_PARSER_REQUEST_INVALID");

        if (!await permits.WaitAsync(TimeSpan.Zero, cancellationToken))
            throw new CaptureParserProtocolException("CAPTURE_PARSER_BUSY");

        try
        {
            await VerifyAsync(cancellationToken);
            var output = await client.ParseAsync(input, deadline: DateTime.UtcNow + CaptureProtocol.ParseDeadline,
                cancellationToken: cancellationToken);
            CaptureProtocol.ValidateReply(input, output, original);
            return output;
        }
        finally
        {
            permits.Release();
        }
    }

    public void Dispose()
    {
        channel.Dispose();
        permits.Dispose();
    }
}
