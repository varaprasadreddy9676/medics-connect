namespace DeviceConnect.Contracts;

public static class CaptureV2
{
    public const string ReferenceAcquire = "REFERENCE_ACQUIRE";
}

public sealed record RequestCaptureV2(string SchemaVersion, string AssignmentId, string Generation,
    string DeviceSessionId, string ContextId, string IssuanceId, int ContextVersion, string RequestedDeadlineUtc,
    string Capability)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsId(AssignmentId) &&
        WireJson.IsLaneInteger(Generation) && WireJson.IsId(DeviceSessionId) && WireJson.IsId(ContextId) &&
        WireJson.IsId(IssuanceId) && ContextVersion > 0 && WireJson.IsUtc(RequestedDeadlineUtc) &&
        Capability == CaptureV2.ReferenceAcquire;
}

public sealed record CaptureSessionV2(string SchemaVersion, string AssignmentId, string Generation,
    string DeviceSessionId, string GrantSha256)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsId(AssignmentId) &&
        WireJson.IsLaneInteger(Generation) && WireJson.IsId(DeviceSessionId) && WireJson.IsDigest(GrantSha256);
}

public sealed record CaptureStatusV2(string SchemaVersion, string DeviceSessionId, string EventId,
    int ExpectedVersion, string State, string ReasonCode)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsId(DeviceSessionId)
        && WireJson.IsId(EventId) && ExpectedVersion > 0 && (State, ReasonCode) is
            ("ACCEPTED", "OWNERSHIP_VERIFIED") or ("ARMED", "DEVICE_ARMED") or ("EXECUTING", "EXECUTION_RECORDED")
            or ("COMPLETED", "FRAME_DURABLE") or ("UNCERTAIN", "OUTCOME_UNKNOWN")
            or ("FAILED", "DEVICE_UNAVAILABLE") or ("FAILED", "ACQUISITION_REFUSED")
            or ("EXPIRED", "DEADLINE_ELAPSED") or ("EXPIRED", "OWNERSHIP_LOST");
}

public sealed record SignedCaptureV2(string SchemaVersion, Guid CommandId, Guid TenantId, Guid FacilityId,
    Guid GatewayId, Guid DeviceId, Guid AssignmentId, string Generation, Guid DeviceSessionId, Guid ContextId,
    Guid IssuanceId, int ContextVersion, string IssuedAtUtc, string RequestedDeadlineUtc, string ProfileLockSha256,
    string CorrelationSha256, string Capability);
