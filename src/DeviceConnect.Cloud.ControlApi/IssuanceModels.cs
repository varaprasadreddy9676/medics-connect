using DeviceConnect.Contracts;

internal sealed record IssueContextRequest(string SchemaVersion, string SourceVersion, string SourceEvidenceSha256,
    string Issuer, string IdentifierType, string ExternalIdentifier, string IssuanceId, Identifier? SubjectRef)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsLaneInteger(SourceVersion) &&
        WireJson.IsDigest(SourceEvidenceSha256) && new Identifier(Issuer, ExternalIdentifier).IsValid() &&
        IdentifierType is "ORDER" or "ACCESSION" or "SPECIMEN" or "ENCOUNTER" or "PATIENT" or "CAPTURE" &&
        WireJson.IsId(IssuanceId) && (SubjectRef is null || SubjectRef.IsValid());
}

internal sealed record IssueRevisionRequest(string SchemaVersion, string SourceVersion, string SourceEvidenceSha256,
    int ExpectedVersion, string State)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsLaneInteger(SourceVersion) &&
        WireJson.IsDigest(SourceEvidenceSha256) && ExpectedVersion > 0 &&
        State is "ACTIVE" or "CANCELLED" or "EXPIRED" or "SUPERSEDED";
}
