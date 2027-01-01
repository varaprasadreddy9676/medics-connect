using DeviceConnect.Contracts;
using DeviceConnect.Plugin.CaptureSdk;
using DeviceConnect.Plugin.Contracts.Capture.V2;
using Grpc.Core;
using GrpcCaptureParser = DeviceConnect.Plugin.Contracts.Capture.V2.CaptureParser;

namespace DeviceConnect.Plugin.CaptureParser;

public sealed class CaptureParserService(CaptureParserIdentity identity) : GrpcCaptureParser.CaptureParserBase
{
    private readonly SemaphoreSlim gate = new(CaptureProtocol.MaxConcurrency, CaptureProtocol.MaxConcurrency);

    public override Task<HandshakeReply> Handshake(HandshakeRequest request, ServerCallContext context)
    {
        try
        {
            return Task.FromResult(identity.Respond(request));
        }
        catch (CaptureParserProtocolException)
        {
            throw new RpcException(new Status(StatusCode.PermissionDenied, "CAPTURE_PARSER_HANDSHAKE_REFUSED"));
        }
    }

    public override Task<HealthReply> Health(HealthRequest request, ServerCallContext context) =>
        Task.FromResult(new HealthReply { Ready = true, StatusCode = "READY" });

    public override Task<ParseReply> Parse(ParseRequest request, ServerCallContext context)
    {
        if (!gate.Wait(TimeSpan.Zero, context.CancellationToken))
            throw new RpcException(new Status(StatusCode.ResourceExhausted, "CAPTURE_PARSER_BUSY"));

        try
        {
            if (!CaptureProtocol.IsIntact(request))
                throw new RpcException(new Status(StatusCode.InvalidArgument, "CAPTURE_PARSER_REQUEST_INVALID"));
            var result = new ParseReply
            {
                AttemptId = request.AttemptId,
                RawId = request.RawId,
                PayloadSha256 = request.PayloadSha256,
                Outcome = ParseOutcome.Unsupported
            };
            if (request.MappingVersion != CaptureProtocol.MappingVersion)
                return Task.FromResult(result);

            try
            {
                var frame = ReferenceCaptureFrameV2.Parse(request.Payload.Span);
                result.Candidate = CaptureProtocol.CandidateFromFrame(frame);
                result.Outcome = ParseOutcome.Parsed;
            }
            catch (WireException)
            {
                result.Outcome = ParseOutcome.InvalidInput;
            }

            return Task.FromResult(result);
        }
        finally
        {
            gate.Release();
        }
    }
}
