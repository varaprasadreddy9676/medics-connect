using System.Text;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Studio.Twin;

internal static partial class TwinFixtureCompiler
{
    internal const int TrafficLimit = 65_536;
    internal const int MaxSessions = 8;
    internal const int MaxWrites = 16;
    internal const int MaxReplies = 16;

    internal static TwinPlan Compile(TwinFixtureV1 fixture)
    {
        if (fixture.SchemaVersion != "1.0" || fixture.Wire != "dc.sim.line.v1" || !SafeFixtureId(fixture.FixtureId) ||
            fixture.Frames is not { Length: >= 1 and <= 16 } ||
            fixture.Sessions is not { Length: >= 1 and <= MaxSessions })
            throw new TwinFixtureException("TWIN_FIXTURE_HEADER_INVALID");

        var frames = new Dictionary<string, PlannedFrame>(StringComparer.Ordinal);
        var digests = new HashSet<string>(StringComparer.Ordinal);
        foreach (var frame in fixture.Frames)
        {
            var plan = CompileFrame(frame);
            if (!frames.TryAdd(plan.Id, plan) || !digests.Add(plan.Digest))
                throw new TwinFixtureException("TWIN_FRAME_IDENTITY_REPEATED");
        }

        var total = 0;
        var sessions = new PlannedSession[fixture.Sessions.Length];
        for (var index = 0; index < sessions.Length; index++)
        {
            var session = fixture.Sessions[index];
            if (session is null || (index == 0 && session.RestartJournalBefore) ||
                session.End is not ("PEER_EOF" or "PARTIAL_TIMEOUT" or "ACK_LOST") ||
                session.Writes is not { Length: >= 1 and <= MaxWrites } ||
                session.ExpectedReports is not { Length: <= MaxReplies } ||
                session.ExpectedFrames is not { Length: <= 128 })
                throw new TwinFixtureException("TWIN_SESSION_INVALID");

            foreach (var code in session.ExpectedReports)
                if (code is not ("PARTIAL_TIMEOUT" or "PARTIAL_DISCONNECT" or "BAD_FRAME" or "CONFLICT"))
                    throw new TwinFixtureException("TWIN_EXPECTATION_INVALID");
            foreach (var expected in session.ExpectedFrames)
                if (expected is null || expected.FrameId is null || !frames.ContainsKey(expected.FrameId) ||
                    expected.CaptureDisposition is not ("QUEUED" or "CONFLICT" or "BAD_FRAME") ||
                    expected.ReferenceGrammar is not ("VALID" or "MISSING_CONTEXT" or "INVALID"))
                    throw new TwinFixtureException("TWIN_EXPECTATION_INVALID");

            var writes = new PlannedWrite[session.Writes.Length];
            for (var writeIndex = 0; writeIndex < writes.Length; writeIndex++)
            {
                writes[writeIndex] = CompileWrite(session.Writes[writeIndex], frames);
                total += writes[writeIndex].Bytes.Length;
                if (total > TrafficLimit)
                    throw new TwinFixtureException("TWIN_TRAFFIC_LIMIT");
            }

            var finalWrite = writes[^1].Bytes;
            if ((session.End == "PARTIAL_TIMEOUT" && finalWrite[^1] == (byte)'\n') ||
                (session.End == "ACK_LOST" && (writes.Length != 1 || finalWrite[^1] != (byte)'\n' ||
                    finalWrite.AsSpan()[..^1].Contains((byte)'\n') || writes[0].Replies.Length != 0 ||
                    SimulatorFraming.ReadMessageId(finalWrite) is null)))
                throw new TwinFixtureException("TWIN_FAULT_SHAPE_INVALID");

            sessions[index] = new(session.RestartJournalBefore, session.End, writes, session.ExpectedReports.ToArray(),
                session.ExpectedFrames.ToArray());
        }
        return new(fixture.FixtureId, sessions, frames.Values.ToDictionary(frame => frame.Digest, StringComparer.Ordinal));
    }

    internal static bool SafeFixtureId(string? value) => value is { Length: <= 80 } && FixtureIdPattern().IsMatch(value);

    private static PlannedFrame CompileFrame(TwinFrameV1 frame)
    {
        if (frame is null || frame.FrameId is not { Length: <= 32 } || !FrameIdPattern().IsMatch(frame.FrameId) ||
            !WireJson.IsDigest(frame.PayloadSha256))
            throw new TwinFixtureException("TWIN_FRAME_INVALID");

        byte[] bytes;
        if (frame is { Kind: "UNRECOGNIZED", MessageId: null, ContextIdentifier: null, Right: null, Left: null })
        {
            bytes = "TWIN-MALFORMED\n"u8.ToArray();
        }
        else if (frame.Kind == "CAPTURE" &&
                 frame.MessageId is { Length: <= 24 } && MessageIdPattern().IsMatch(frame.MessageId) &&
                 frame.ContextIdentifier is { Length: <= 40 } && ContextPattern().IsMatch(frame.ContextIdentifier) &&
                 AllowedValue(frame.Right) && AllowedValue(frame.Left))
        {
            bytes = Encoding.ASCII.GetBytes($"DC1|MID={frame.MessageId}|CTX={frame.ContextIdentifier}|R={frame.Right}|L={frame.Left}\n");
        }
        else
        {
            throw new TwinFixtureException("TWIN_FRAME_INVALID");
        }

        if (WireJson.Sha256(bytes) != frame.PayloadSha256)
            throw new TwinFixtureException("TWIN_FRAME_DIGEST_MISMATCH");
        return new(frame.FrameId, frame.PayloadSha256, bytes, ParserWire.ReadReferenceFrame(bytes));
    }

    private static PlannedWrite CompileWrite(TwinWriteV1 write, Dictionary<string, PlannedFrame> frames)
    {
        if (write is null || write.Slices is not { Length: >= 1 and <= 16 } ||
            write.ExpectedReplies is not { Length: <= MaxReplies } ||
            write.ExpectedReplies.Any(reply => reply is null || reply.Length > 60 || !ReplyPattern().IsMatch(reply)))
            throw new TwinFixtureException("TWIN_WRITE_INVALID");

        using var bytes = new MemoryStream();
        foreach (var slice in write.Slices)
        {
            if (slice is null || slice.FrameId is null || !frames.TryGetValue(slice.FrameId, out var frame) ||
                slice.Offset < 0 || slice.Length < 1 || slice.Offset > frame.Bytes.Length ||
                slice.Length > frame.Bytes.Length - slice.Offset)
                throw new TwinFixtureException("TWIN_SLICE_INVALID");
            bytes.Write(frame.Bytes.AsSpan(slice.Offset, slice.Length));
        }
        return new(bytes.ToArray(), write.ExpectedReplies.ToArray());
    }

    private static bool AllowedValue(string? value) =>
        value == "BAD" || (value is { Length: >= 1 and <= 13 } && ValuePattern().IsMatch(value));

    [GeneratedRegex(@"\Adc\.twin\.[a-z0-9]+(?:[.-][a-z0-9]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex FixtureIdPattern();
    [GeneratedRegex(@"\A[a-z][a-z0-9-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex FrameIdPattern();
    [GeneratedRegex(@"\ATWIN-[A-Z0-9._-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex MessageIdPattern();
    [GeneratedRegex(@"\A(?:TEST-[A-Z0-9._-]+)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ContextPattern();
    [GeneratedRegex(@"\A[0-9]{1,6}(?:\.[0-9]{1,6})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValuePattern();
    [GeneratedRegex(@"\A(?:ACK\|TWIN-[A-Z0-9._-]+|NAK\|TWIN-[A-Z0-9._-]+\|CONFLICT|NAK\|\|BAD_FRAME)\n\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex ReplyPattern();
}

internal sealed record TwinPlan(string FixtureId, PlannedSession[] Sessions, Dictionary<string, PlannedFrame> FramesByDigest);
internal sealed record PlannedFrame(string Id, string Digest, byte[] Bytes, ReferenceFrame? Grammar);
internal sealed record PlannedSession(bool Restart, string End, PlannedWrite[] Writes, string[] Reports, TwinExpectedFrameV1[] Frames);
internal sealed record PlannedWrite(byte[] Bytes, string[] Replies);
internal sealed class TwinFixtureException(string code) : Exception(code);
