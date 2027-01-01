namespace DeviceConnect.Contracts;

public sealed record CatalogDependencyV3(string PackageId, string Version, string Platform, string ArchiveSha256);

public sealed record CatalogDescriptorV3(string SchemaVersion, string PackageId, string Version, string PublisherId,
    string Platform, string ArchiveSha256, string ManifestSha256, string Model, string Manufacturer, string Protocol,
    CatalogDependencyV3[] Dependencies);

public sealed record CatalogPackageV3(string PackageId, string Version, string Role, string PublisherId, string Platform,
    int SdkMajor, int SdkMinor, string MinHost, string MaxHostExclusive, string ArchiveSha256, string ManifestSha256,
    string License, string Certification, string State, CatalogDependencyV3[] Dependencies, string? PublishedAtUtc,
    int Revision, string Model, string Manufacturer, string Protocol, string SigningCertificateSha256,
    string[] Capabilities, string ScanSha256, string TestSha256, string SbomSha256);

public sealed record CatalogPageV3(string SchemaVersion, CatalogPackageV3[] Items, string? NextCursor);

public sealed record CatalogDecisionV3(string SchemaVersion, string EventId, int ExpectedRevision, string State,
    string EvidenceSha256);

public sealed record CatalogPreflightV3(string SchemaVersion, string ProfileLockSha256, string ArchiveSha256,
    string HostVersion, int SdkMajor, int SdkMinor, string Platform, string Ring);

public sealed record CatalogPreflightResultV3(string SchemaVersion, string State, string Code,
    string ProfileLockSha256, string ArchiveSha256, string Ring);
