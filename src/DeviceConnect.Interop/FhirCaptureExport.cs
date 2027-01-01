using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Interop;

internal static class FhirCaptureExport
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static InteropExport.Ready Build(CanonicalCaptureV2 capture, ExportApproval approval)
    {
        var resultId = capture.ResultId.ToString("D");
        var baseUrl = approval.FhirNamespace;
        var identifier = new FhirIdentifier(baseUrl + "/identifier/result-id", resultId);
        var basedOn = new FhirReference("ServiceRequest", Identifier: Id(capture.Context.Identifier));
        var subject = capture.Context.Subject is { } patient
            ? new FhirReference("Patient", Identifier: Id(patient)) : null;
        var device = new FhirReference("Device", Identifier: new(baseUrl + "/identifier/device-id", capture.Source.DeviceId.ToString("D")));
        var observed = capture.Source.DeviceAssertedCapture.ValueUtc;

        var observations = capture.Panel.Observations.Select((item, index) =>
        {
            var mapping = approval.Measurements[index];
            var id = FormattableString.Invariant($"{resultId}-{item.Position}");
            return new FhirEntry(baseUrl + "/Observation/" + id, new FhirObservation(id, approval.FhirStatus,
                Code(approval, mapping.ExportCode, mapping.Display), [basedOn], subject, device, observed,
                new FhirQuantity(FhirDecimal(item.ValueDecimal)),
                [
                    Extension("source-field", item.SourceField),
                    Extension("source-laterality", item.Laterality),
                    Extension("original-decimal-lexeme", item.ValueOriginal),
                    Extension("original-decimal-scale", item.DecimalScale.ToString(System.Globalization.CultureInfo.InvariantCulture))
                ]));
        }).ToArray();
        var resultReferences = observations.Select(item => new FhirReference("Observation", item.FullUrl)).ToArray();
        var report = new FhirEntry(baseUrl + "/DiagnosticReport/" + resultId, new FhirReport(resultId,
            approval.FhirStatus, Code(approval, approval.ExportPanelCode, approval.ExportPanelDisplay),
            [identifier], [basedOn], subject, observed, resultReferences));
        var provenance = new FhirEntry(baseUrl + "/Provenance/" + resultId, new FhirProvenance(resultId,
            [new("DiagnosticReport", report.FullUrl), .. resultReferences], capture.Decision.EvaluatedAtUtc,
            [new(device)],
            [new("source", new(Identifier: new(baseUrl + "/identifier/raw-id", capture.Source.RawId.ToString("D"))))],
            ExportProvenance.Fields(capture, approval).Select(field => Extension(field.Key, field.Value)).ToArray()));
        var bundle = new FhirBundle(resultId, identifier, [report, .. observations, provenance]);
        return new("application/fhir+json", JsonSerializer.SerializeToUtf8Bytes(bundle, JsonOptions));

        FhirExtension Extension(string key, string value) => new(baseUrl + "/StructureDefinition/" + key, value);
    }

    private static FhirIdentifier Id(QualifiedCaptureIdentifierV2 input) => new(input.Issuer, input.Value);

    private static FhirCodeableConcept Code(ExportApproval approval, string code, string display) =>
        new([new(approval.FhirCodeSystem, code, display)]);

    private static JsonElement FhirDecimal(string original)
    {
        var point = original.IndexOf('.');
        var integer = point < 0 ? original : original[..point];
        var withoutLeadingZeros = integer.TrimStart('0');
        var jsonNumber = (withoutLeadingZeros.Length == 0 ? "0" : withoutLeadingZeros) +
            (point < 0 ? "" : original[point..]);
        using var document = JsonDocument.Parse(jsonNumber);
        return document.RootElement.Clone();
    }

    private sealed record FhirBundle(string Id, FhirIdentifier Identifier, FhirEntry[] Entry)
    {
        [JsonPropertyOrder(-1)]
        public string ResourceType => "Bundle";
        public string Type => "collection";
    }
    private sealed record FhirEntry(string FullUrl, object Resource);
    private sealed record FhirIdentifier(string System, string Value);
    private sealed record FhirReference(string? Type = null, string? Reference = null, FhirIdentifier? Identifier = null);
    private sealed record FhirCodeableConcept(FhirCoding[] Coding);
    private sealed record FhirCoding(string System, string Code, string Display);
    private sealed record FhirQuantity(JsonElement Value);
    private sealed record FhirExtension(string Url, string ValueString);
    private sealed record FhirObservation(string Id, string Status, FhirCodeableConcept Code, FhirReference[] BasedOn,
        FhirReference? Subject, FhirReference Device, string? EffectiveDateTime, FhirQuantity ValueQuantity,
        FhirExtension[] Extension)
    {
        [JsonPropertyOrder(-1)]
        public string ResourceType => "Observation";
    }
    private sealed record FhirReport(string Id, string Status, FhirCodeableConcept Code, FhirIdentifier[] Identifier,
        FhirReference[] BasedOn, FhirReference? Subject, string? EffectiveDateTime, FhirReference[] Result)
    {
        [JsonPropertyOrder(-1)]
        public string ResourceType => "DiagnosticReport";
    }
    private sealed record FhirProvenance(string Id, FhirReference[] Target, string Recorded, FhirAgent[] Agent,
        FhirEntity[] Entity, FhirExtension[] Extension)
    {
        [JsonPropertyOrder(-1)]
        public string ResourceType => "Provenance";
    }
    private sealed record FhirAgent(FhirReference Who);
    private sealed record FhirEntity(string Role, FhirReference What);
}
