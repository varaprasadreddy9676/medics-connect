using System.Net.Sockets;
using System.Security.Cryptography;
using DeviceConnect.Plugin.Contracts.Parser.V1;
using Google.Protobuf;
using Grpc.Net.Client;

namespace DeviceConnect.Plugin.Sdk;

public sealed class ParserClient : IDisposable
{
    private readonly GrpcChannel channel;
    private readonly ParserPlugin.ParserPluginClient client;
    private readonly ParserIdentity identity;
    private readonly SemaphoreSlim permits = new(ParserWire.MaxConcurrency, ParserWire.MaxConcurrency);

    public ParserClient(string socketPath, ParserIdentity identity)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        if (OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(socketPath))
            throw new ArgumentException("An absolute Unix socket path is required.", nameof(socketPath));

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
            MaxReceiveMessageSize = ParserWire.MaxReplyBytes,
            MaxSendMessageSize = ParserWire.MaxRpcBytes
        });
        client = new ParserPlugin.ParserPluginClient(channel);
    }

    public async Task VerifyAsync(CancellationToken cancellationToken = default)
    {
        var response = await client.HandshakeAsync(identity.CreateHandshake(),
            deadline: DateTime.UtcNow + ParserWire.HandshakeDeadline, cancellationToken: cancellationToken);
        identity.Verify(response);
    }

    public async Task<ParseReply> ParseAsync(ParseRequest request, string? expectedSourceMessageId,
        CancellationToken cancellationToken = default)
    {
        if (!ParserWire.IsRequestIntact(request) || request.MappingVersion != ParserWire.MappingVersion)
            throw new ParserProtocolException("PARSER_REQUEST_INVALID");

        if (!await permits.WaitAsync(TimeSpan.Zero, cancellationToken))
            throw new ParserProtocolException("PARSER_CLIENT_BUSY");

        try
        {
            await VerifyAsync(cancellationToken);
            var response = await client.ParseAsync(request,
                deadline: DateTime.UtcNow + ParserWire.ParseDeadline, cancellationToken: cancellationToken);
            ParserWire.ValidateReply(request, response, expectedSourceMessageId);
            return response;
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

public sealed class ParserIdentity
{
    private readonly ByteString launchNonce;
    public string PluginId { get; }
    public string PackageVersion { get; }
    public string ManifestSha256 { get; }

    public ParserIdentity(string pluginId, string packageVersion, string manifestSha256, ReadOnlySpan<byte> nonce)
    {
        if (!ParserWire.IsPluginId(pluginId) || !ParserWire.IsVersion(packageVersion) ||
            !ParserWire.IsDigest(manifestSha256) || nonce.Length != 32)
            throw new ArgumentException("Invalid parser deployment identity.");

        PluginId = pluginId;
        PackageVersion = packageVersion;
        ManifestSha256 = manifestSha256;
        launchNonce = ByteString.CopyFrom(nonce);
    }

    internal HandshakeRequest CreateHandshake() => new()
    {
        ContractId = ParserWire.ContractId,
        Major = 1,
        Minor = 0,
        ExpectedPluginId = PluginId,
        ExpectedPackageVersion = PackageVersion,
        ManifestSha256 = ManifestSha256,
        LaunchNonce = launchNonce
    };

    public HandshakeReply Respond(HandshakeRequest request)
    {
        if (request is not { ContractId: ParserWire.ContractId, Major: 1, Minor: 0 } ||
            request.ExpectedPluginId != PluginId || request.ExpectedPackageVersion != PackageVersion ||
            request.ManifestSha256 != ManifestSha256 ||
            !CryptographicOperations.FixedTimeEquals(request.LaunchNonce.Span, launchNonce.Span))
            throw new ParserProtocolException("PARSER_HANDSHAKE_MISMATCH");

        return new HandshakeReply
        {
            ContractId = ParserWire.ContractId,
            Major = 1,
            Minor = 0,
            PluginId = PluginId,
            PackageVersion = PackageVersion,
            ManifestSha256 = ManifestSha256,
            LaunchNonce = launchNonce,
            Capabilities = { "parse" },
            Ready = true
        };
    }

    internal void Verify(HandshakeReply response)
    {
        if (response is not { ContractId: ParserWire.ContractId, Major: 1, Minor: 0, Ready: true } ||
            response.PluginId != PluginId || response.PackageVersion != PackageVersion ||
            response.ManifestSha256 != ManifestSha256 ||
            !CryptographicOperations.FixedTimeEquals(response.LaunchNonce.Span, launchNonce.Span) ||
            response.Capabilities.Count != 1 || response.Capabilities[0] != "parse")
            throw new ParserProtocolException("PARSER_HANDSHAKE_MISMATCH");
    }
}
