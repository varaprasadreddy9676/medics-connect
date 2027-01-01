namespace DeviceConnect.Studio.Twin;

public sealed record TwinFixtureV1(string SchemaVersion, string FixtureId, string Wire, TwinFrameV1[] Frames,
    TwinSessionV1[] Sessions);

public sealed record TwinFrameV1(string FrameId, string Kind, string? MessageId, string? ContextIdentifier,
    string? Right, string? Left, string PayloadSha256);

public sealed record TwinSessionV1(bool RestartJournalBefore, string End, TwinWriteV1[] Writes, string[] ExpectedReports,
    TwinExpectedFrameV1[] ExpectedFrames);

public sealed record TwinWriteV1(TwinFrameSliceV1[] Slices, string[] ExpectedReplies);
public sealed record TwinFrameSliceV1(string FrameId, int Offset, int Length);
public sealed record TwinExpectedFrameV1(string FrameId, string CaptureDisposition, string ReferenceGrammar);

public sealed record TwinResultV1(string SchemaVersion, string FixtureId, string State, string ReasonCode,
    string? TranscriptSha256, TwinSessionTraceV1[] Sessions);

public sealed record TwinSessionTraceV1(int Session, bool JournalReopened, string End, bool AckSuppressedAfterCommit,
    int BytesReadAtGateway, TwinWriteTraceV1[] Writes, string[] ObservedReports, string[] DurableIncidents,
    TwinDurableFrameV1[] DurableFrames, string[] UnsolicitedReplies, bool EvidenceIdentityStable, bool MatchesExpected);

public sealed record TwinWriteTraceV1(int ByteLength, string BytesBase64, string[] ObservedReplies, bool FullyReadAtGateway);

public sealed record TwinDurableFrameV1(int Sequence, string? FrameId, int ByteLength, string PayloadSha256,
    string CaptureDisposition, string ReferenceGrammar, string? SourceMessageId, string? SourceContextIdentifier,
    string? RightLexeme, string? LeftLexeme);
