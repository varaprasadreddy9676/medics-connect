namespace DeviceConnect.Contracts;

public sealed record RelayRouteBindingStatusV2(string SchemaVersion, Guid TenantId, Guid FacilityId, Guid RelayId,
    Guid RouteId, Guid DestinationId, string GrantEpoch);
