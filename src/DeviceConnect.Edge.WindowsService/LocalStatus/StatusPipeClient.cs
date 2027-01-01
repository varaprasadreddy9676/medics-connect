using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using Grpc.Net.Client;

namespace DeviceConnect.Edge.LocalStatus;

[SupportedOSPlatform("windows")]
public static class StatusPipeClient
{
    public const string ServiceName = "DeviceConnectEdge";
    public const string PipeName = "DeviceConnect.Edge.Status.v1";
    public const string ReadersGroup = "DeviceConnect Status Readers";
    public const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;

    public static GrpcChannel Connect() => GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
    {
        HttpHandler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(3),
            ConnectCallback = async (_, cancellationToken) =>
            {
                var stream = OpenLocalPipe();
                try
                {
                    await stream.ConnectAsync(cancellationToken);
                    var expectedOwner = new NTAccount(@"NT SERVICE", ServiceName).Translate(typeof(SecurityIdentifier));
                    if (!expectedOwner.Equals(stream.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
                        throw new UnauthorizedAccessException("The Device Connect status pipe failed identity verification.");
                    return stream;
                }
                catch
                {
                    await stream.DisposeAsync();
                    throw;
                }
            }
        },
        DisposeHttpClient = true,
        MaxReceiveMessageSize = 4096
    });

    public static NamedPipeClientStream OpenLocalPipe() => new(
        ".", PipeName, ClientRights, PipeOptions.Asynchronous,
        TokenImpersonationLevel.Anonymous, HandleInheritability.None);
}
