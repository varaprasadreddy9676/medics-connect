namespace DeviceConnect.Contracts;

public sealed record RelayRecoveryCoverageV2(string SchemaVersion, Guid RouteId, Guid DestinationId,
    string AfterCursor, string FeedHeadCursor, string HandoffHeadBeyondCursor, string ApplicationHeadBeyondCursor);
