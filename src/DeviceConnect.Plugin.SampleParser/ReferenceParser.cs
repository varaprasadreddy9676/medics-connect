using DeviceConnect.Plugin.Contracts.Parser.V1;
using DeviceConnect.Plugin.Sdk;
using Grpc.Core;

namespace DeviceConnect.Plugin.SampleParser;

public sealed class ReferenceParser(ParserIdentity identity) : ParserPlugin.ParserPluginBase
{
    private readonly SemaphoreSlim permits = new(ParserWire.MaxConcurrency, ParserWire.MaxConcurrency);

    public override Task<HandshakeReply> Handshake(HandshakeRequest request, ServerCallContext context)
    {
        try
        {
            return Task.FromResult(identity.Respond(request));
        }
        catch (ParserProtocolException)
        {
            throw new RpcException(new Status(StatusCode.PermissionDenied, "PARSER_HANDSHAKE_MISMATCH"));
        }
    }

    public override Task<ParseReply> Parse(ParseRequest request, ServerCallContext context)
    {
        context.CancellationToken.ThrowIfCancellationRequested();
        if (!permits.Wait(TimeSpan.Zero, context.CancellationToken))
            throw new RpcException(new Status(StatusCode.ResourceExhausted, "PARSER_BUSY"));

        try
        {
            return Task.FromResult(ParseFrame(request));
        }
        finally
        {
            permits.Release();
        }
    }

    public override Task<HealthReply> Health(HealthRequest request, ServerCallContext context) =>
        Task.FromResult(new HealthReply { Ready = true, StatusCode = "READY" });

    private static ParseReply ParseFrame(ParseRequest request)
    {
        if (!ParserWire.IsRequestIntact(request))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PARSER_REQUEST_INVALID"));

        var reply = new ParseReply
        {
            AttemptId = request.AttemptId,
            RawId = request.RawId,
            PayloadSha256 = request.PayloadSha256
        };
        if (request.MappingVersion != ParserWire.MappingVersion)
        {
            reply.Status = ParseStatus.Unsupported;
            return reply;
        }

        var frame = ParserWire.ReadReferenceFrame(request.Payload.Span);
        if (frame is null)
        {
            reply.Status = ParseStatus.InvalidInput;
            reply.Warnings.Add(new ParseWarning { Code = "UNRECOGNIZED_FRAME", Blocking = true });
            return reply;
        }

        reply.Status = ParseStatus.Parsed;
        reply.SourceStatus = "not-supplied";
        reply.SourceMessageId = frame.MessageId;
        reply.SourceContextIdentifier = frame.ContextIdentifier;
        reply.Fields.Add(Field("R", frame.Right));
        reply.Fields.Add(Field("L", frame.Left));
        if (frame.ContextIdentifier.Length == 0)
        {
            reply.Warnings.Add(new ParseWarning
            {
                Code = "UNMATCHED_CONTEXT",
                SourceField = "CTX",
                Blocking = true
            });
        }
        return reply;
    }

    private static CandidateField Field(string name, string lexeme) => new()
    {
        SourceField = name,
        OriginalValue = lexeme,
        DecimalLexeme = lexeme,
        ValueKind = "decimal"
    };
}
