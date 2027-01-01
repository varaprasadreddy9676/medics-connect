namespace DeviceConnect.Cloud.Dispatcher;

public sealed record RouteScope(Guid TenantId, Guid FacilityId, Guid DestinationId);

public sealed record DeliveryLease(
    RouteScope Scope, Guid EventId, Guid ResultId, int Revision, string EventType, byte[] Body,
    Guid AttemptId, int Attempt, int AttemptLimit, DateTime DeadlineUtc, bool Idempotent, bool AlreadyAmbiguous,
    string ApprovedOrigin, string KeyId, Guid? CaptureDirectRouteId = null);

public enum SendOutcome
{
    TransportAccepted,
    RateLimited,
    RemoteFailure,
    NoResponse,
    Rejected,
    RouteRefused,
    InvalidEvent,
    TlsFailure,
}

public sealed record SendObservation(SendOutcome Outcome, int? HttpStatus = null, TimeSpan? RetryAfter = null)
{
    public string Code => Outcome switch
    {
        SendOutcome.TransportAccepted => "HTTP_TRANSPORT_ACCEPTED",
        SendOutcome.RateLimited => "HTTP_RATE_LIMITED",
        SendOutcome.RemoteFailure => "HTTP_REMOTE_FAILURE",
        SendOutcome.NoResponse => "HTTP_NO_RESPONSE",
        SendOutcome.Rejected => "HTTP_REJECTED",
        SendOutcome.RouteRefused => "ROUTE_BINDING_REFUSED",
        SendOutcome.InvalidEvent => "EVENT_CONTRACT_REFUSED",
        SendOutcome.TlsFailure => "WEBHOOK_TLS_FAILED",
        _ => throw new InvalidOperationException("Unknown webhook observation."),
    };

    public bool MayHaveApplied => Outcome is SendOutcome.TransportAccepted or SendOutcome.RemoteFailure or SendOutcome.NoResponse;
    public bool Retryable => Outcome is SendOutcome.RemoteFailure or SendOutcome.NoResponse or SendOutcome.RateLimited;
}
