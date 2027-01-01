using System.Runtime.Versioning;
using DeviceConnect.Plugin.Contracts.Parser.V1;
using DeviceConnect.Plugin.SampleParser;
using DeviceConnect.Plugin.Sdk;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal sealed class ParserTransportFault(ParserIdentity identity, bool waitForDeadline) : ParserPlugin.ParserPluginBase
{
    internal TaskCompletionSource RequestArrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource RequestCancelled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource<int> OversizedReplyBytes { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    [UnsupportedOSPlatform("windows")]
    internal async Task<WebApplication> StartAsync(string socket, CancellationToken ct)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
            options.ListenUnixSocket(socket, listen => listen.Protocols = HttpProtocols.Http2));
        builder.Services.AddSingleton(this);
        builder.Services.AddGrpc(options => options.MaxSendMessageSize = ParserWire.MaxReplyBytes * 2);
        var app = builder.Build();
        try
        {
            app.MapGrpcService<ParserTransportFault>();
            await ParserApp.StartAsync(app, socket, ct);
            return app;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    public override Task<HandshakeReply> Handshake(HandshakeRequest request, ServerCallContext context) =>
        Task.FromResult(identity.Respond(request));

    public override async Task<ParseReply> Parse(ParseRequest request, ServerCallContext context)
    {
        RequestArrived.TrySetResult();
        if (waitForDeadline)
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, context.CancellationToken);
            }
            catch (OperationCanceledException) when (context.CancellationToken.IsCancellationRequested)
            {
                RequestCancelled.TrySetResult();
                throw;
            }
        }

        var reply = await new ReferenceParser(identity).Parse(request, context);
        reply.Fields[0].OriginalValue = new string('x', ParserWire.MaxReplyBytes + 1);
        OversizedReplyBytes.TrySetResult(reply.CalculateSize());
        return reply;
    }
}
