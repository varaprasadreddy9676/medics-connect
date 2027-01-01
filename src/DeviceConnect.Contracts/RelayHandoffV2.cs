namespace DeviceConnect.Contracts;

public sealed record RelayHandoffRequestV2(string SchemaVersion, Guid HandoffId, Guid ResultId, int Revision,
    string RepresentationSha256, string Cursor)
{
    public bool IsValid() => SchemaVersion == "2.0" && HandoffId != Guid.Empty && ResultId != Guid.Empty &&
        Revision > 0 && WireJson.IsDigest(RepresentationSha256) && WireJson.IsLaneInteger(Cursor);
}

public sealed record RelayCloudHandoffAcceptanceV2(string SchemaVersion, string State, Guid HandoffId, Guid EventId,
    string RecordedAtUtc);
