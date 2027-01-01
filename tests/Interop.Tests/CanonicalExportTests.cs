using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Interop;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using NHapi.Base.Parser;
using NHapi.Base.Util;
using NHapi.Model.V251.Message;
using Xunit;

namespace Interop.Tests;

public sealed class CanonicalExportTests
{
    private static readonly JsonSerializerOptions StrictFhir = new JsonSerializerOptions().ForFhir(ModelInfo.ModelInspector);
    private static readonly CanonicalCaptureV2 Capture = JsonSerializer.Deserialize<CanonicalCaptureV2>(
        Read("canonical-capture.v2.json"), WireJson.Options)!;
    private static readonly DateTimeOffset MessageTime = new(2026, 10, 4, 12, 32, 43, 100, TimeSpan.Zero);
    private static readonly ExpectedExports Expected = JsonSerializer.Deserialize<ExpectedExports>(
        Read("expected-exports.json"), WireJson.Options)!;

    [Fact]
    public void FhirR4DeserializesWithThePinnedStructuralValidator()
    {
        var ready = Ready(CanonicalInteropExporter.ExportFhirR4(Capture), "application/fhir+json");
        var bundle = JsonSerializer.Deserialize<Bundle>(ready.Payload.Span, StrictFhir)!;
        Assert.Equal(Bundle.BundleType.Collection, bundle.Type);
        Assert.Equal(Expected.Fhir.ResourceTypes, bundle.Entry.Select(entry => entry.Resource?.TypeName));
        var report = Assert.IsType<DiagnosticReport>(bundle.Entry[0].Resource);
        Assert.Equal(Expected.Fhir.Panel, Assert.Single(report.Code.Coding).Code);
        var order = Assert.Single(report.BasedOn);
        Assert.Equal("ServiceRequest", order.Type);
        var orderIdentifier = Assert.IsType<Identifier>(order.Identifier);
        Assert.Equal(Capture.Context.Identifier.Issuer, orderIdentifier.System);
        Assert.Equal(Capture.Context.Identifier.Value, orderIdentifier.Value);
        Assert.Null(report.Subject);
        Assert.Null(report.Effective);
        Assert.Empty(report.ConclusionCode);
        Assert.Equal(bundle.Entry.Skip(1).Take(2).Select(entry => entry.FullUrl),
            report.Result.Select(reference => reference.Reference));

        using var document = JsonDocument.Parse(ready.Payload);
        var entries = document.RootElement.GetProperty("entry");
        for (var index = 0; index < Expected.Fhir.Codes.Length; index++)
        {
            var observation = Assert.IsType<Observation>(bundle.Entry[index + 1].Resource);
            var coding = Assert.Single(observation.Code.Coding);
            Assert.Equal(Expected.Fhir.Codes[index], coding.Code);
            Assert.Equal(Expected.Fhir.CodeSystem, coding.System);
            Assert.Equal(ObservationStatus.Final, observation.Status);
            Assert.Null(observation.Effective);
            Assert.Null(observation.Subject);
            Assert.Null(observation.Specimen);
            Assert.Empty(observation.Interpretation);
            Assert.Empty(observation.ReferenceRange);
            var quantity = Assert.IsType<Quantity>(observation.Value);
            Assert.Null(quantity.Code);
            Assert.Null(quantity.Unit);
            Assert.Null(quantity.System);
            var numeric = entries[index + 1].GetProperty("resource").GetProperty("valueQuantity").GetProperty("value");
            Assert.Equal(Expected.Fhir.QuantityLexemes[index], numeric.GetRawText());
            Assert.Equal(Expected.Fhir.OriginalLexemes[index], Extension(observation, "original-decimal-lexeme"));
            Assert.Equal(Capture.Panel.Observations[index].Laterality, Extension(observation, "source-laterality"));
        }

        var provenance = Assert.IsType<Provenance>(bundle.Entry[3].Resource);
        Assert.Equal(bundle.Entry.Take(3).Select(entry => entry.FullUrl), provenance.Target.Select(target => target.Reference));
        Assert.Equal(Capture.Source.RawId.ToString("D"), Assert.Single(provenance.Entity).What?.Identifier?.Value);
        Assert.Equal(Capture.Source.ParserPackageSha256, Extension(provenance, "parser-package-sha256"));
        Assert.Equal(Capture.Context.IssuanceId.ToString("D"), Extension(provenance, "context-issuance-id"));
        Assert.Equal(Capture.Source.MessageId, Extension(provenance, "original-message-id"));
        Assert.Equal(Capture.Decision.EvaluationId.ToString("D"), Extension(provenance, "evaluation-id"));
        Assert.Equal(ready.Payload.ToArray(), Ready(CanonicalInteropExporter.ExportFhirR4(Capture), ready.ContentType).Payload.ToArray());
    }

    [Fact]
    public void Hl7DecodesWithThePinnedModelWithoutSubstitutingMissingValues()
    {
        var ready = Ready(CanonicalInteropExporter.ExportHl7V251(Capture, Expected.Hl7.MessageControlId, MessageTime), "application/hl7-v2");
        var encoded = Encoding.ASCII.GetString(ready.Payload.Span);
        var parsed = Assert.IsType<ORU_R01>(new PipeParser().Parse(encoded));
        var fields = new Terser(parsed);
        const string order = "/PATIENT_RESULT/ORDER_OBSERVATION";
        Assert.Equal(Expected.Hl7.RecordVersion, fields.Get("/MSH-12-1"));
        Assert.Equal(Expected.Hl7.MessageControlId, fields.Get("/MSH-10"));
        Assert.Equal("T", fields.Get("/MSH-11-1"));
        Assert.Equal("20261004123243.100+0000", fields.Get("/MSH-7-1"));
        Assert.Equal("ORU", fields.Get("/MSH-9-1"));
        Assert.Equal("R01", fields.Get("/MSH-9-2"));
        Assert.Equal("ORU_R01", fields.Get("/MSH-9-3"));
        Assert.Equal(Capture.Context.Identifier.Value, fields.Get(order + "/OBR-2-1"));
        Assert.Equal(Expected.Hl7.OrderNamespace, fields.Get(order + "/OBR-2-2"));
        Assert.Equal(Expected.Hl7.Panel, fields.Get(order + "/OBR-4-1"));
        Assert.Equal(Expected.Hl7.AssignedStatus, fields.Get(order + "/OBR-25"));
        Assert.True(string.IsNullOrEmpty(fields.Get(order + "/OBR-7-1")));
        for (var index = 0; index < Expected.Hl7.Codes.Length; index++)
        {
            var obx = FormattableString.Invariant($"{order}/OBSERVATION({index})/OBX");
            Assert.Equal("NM", fields.Get(obx + "-2"));
            Assert.Equal(Expected.Hl7.Codes[index], fields.Get(obx + "-3-1"));
            Assert.Equal("99DEVICECONNECT", fields.Get(obx + "-3-3"));
            Assert.Equal(Expected.Hl7.NumericLexemes[index], fields.Get(obx + "-5"));
            Assert.Equal(Expected.Hl7.AssignedStatus, fields.Get(obx + "-11"));
            Assert.True(string.IsNullOrEmpty(fields.Get(obx + "-6-1")));
            Assert.True(string.IsNullOrEmpty(fields.Get(obx + "-7")));
            Assert.True(string.IsNullOrEmpty(fields.Get(obx + "-8")));
        }
        Assert.Contains("original-message-id=" + Capture.Source.MessageId, encoded, StringComparison.Ordinal);
        Assert.Contains("payload-sha256=" + Capture.Source.PayloadSha256, encoded, StringComparison.Ordinal);
        Assert.DoesNotContain("\rPID|", encoded, StringComparison.Ordinal);
        Assert.DoesNotContain("\rSPM|", encoded, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', encoded);
        Assert.EndsWith("\r", encoded, StringComparison.Ordinal);
    }

    [Fact]
    public void ExplicitPatientBindingIsLogicalAndDoesNotFabricatePidDemographics()
    {
        var withSubject = Capture with
        {
            Context = Capture.Context with { Subject = new("urn:dc:demo:patient", "PATIENT", "TEST-PATIENT-1") }
        };
        var ready = Ready(CanonicalInteropExporter.ExportFhirR4(withSubject), "application/fhir+json");
        var bundle = JsonSerializer.Deserialize<Bundle>(ready.Payload.Span, StrictFhir)!;
        var report = Assert.IsType<DiagnosticReport>(bundle.Entry[0].Resource);
        var subject = Assert.IsType<ResourceReference>(report.Subject);
        Assert.Equal("Patient", subject.Type);
        var subjectIdentifier = Assert.IsType<Identifier>(subject.Identifier);
        Assert.Equal("urn:dc:demo:patient", subjectIdentifier.System);
        Assert.Equal("TEST-PATIENT-1", subjectIdentifier.Value);
        Assert.DoesNotContain(bundle.Entry, entry => entry.Resource is Patient);
        Assert.Equal(InteropHold.UnsupportedHl7Subject,
            Assert.IsType<InteropExport.Held>(CanonicalInteropExporter.ExportHl7V251(withSubject, "DC01", MessageTime)).Reason);
    }

    [Fact]
    public void ExactDeviceAssertedTimeAndCommandAreSeparateFromReceiptTimes()
    {
        var command = Guid.Parse("00000001-0000-4000-8000-000000000014");
        const string asserted = "2026-10-04T12:32:38.010Z";
        var onDemand = Capture with
        {
            Source = Capture.Source with
            {
                Mode = "ON_DEMAND", CommandId = command, DeviceAssertedCapture = new("DEVICE_ASSERTED", asserted, "MILLISECOND")
            }
        };
        using var tree = JsonDocument.Parse(Ready(CanonicalInteropExporter.ExportFhirR4(onDemand), "application/fhir+json").Payload);
        Assert.All(tree.RootElement.GetProperty("entry").EnumerateArray().Take(3),
            entry => Assert.Equal(asserted, entry.GetProperty("resource").GetProperty("effectiveDateTime").GetString()));
        var wire = Encoding.ASCII.GetString(Ready(CanonicalInteropExporter.ExportHl7V251(onDemand, "DC02", MessageTime), "application/hl7-v2").Payload.Span);
        var terser = new Terser(new PipeParser().Parse(wire));
        Assert.Equal("20261004123238.010+0000", terser.Get("/PATIENT_RESULT/ORDER_OBSERVATION/OBR-7-1"));
        Assert.Contains("command-id=" + command.ToString("D"), wire, StringComparison.Ordinal);
        Assert.Contains("device-capture-time-utc=" + asserted, wire, StringComparison.Ordinal);
        Assert.Contains("gateway-received-at-utc=" + Capture.Source.GatewayReceivedAtUtc, wire, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("AA")]
    [InlineData("AE")]
    [InlineData("AR")]
    public void OriginalModeAckEchoesTheResultMessageControlId(string acknowledgmentCode)
    {
        var export = Ready(CanonicalInteropExporter.ExportHl7V251(Capture, "DC03", MessageTime), "application/hl7-v2");
        var parser = new PipeParser();
        var result = new Terser(parser.Parse(Encoding.ASCII.GetString(export.Payload.Span)));
        var ack = Assert.IsType<ACK>(parser.Parse(
            $"MSH|^~\\&|REFERENCE-HIS||DEVICECONNECT||20261004123244.100+0000||ACK^R01^ACK|REPLY03|T|2.5.1\rMSA|{acknowledgmentCode}|DC03\r"));
        var fields = new Terser(ack);
        Assert.Equal(acknowledgmentCode, fields.Get("/MSA-1"));
        Assert.Equal(result.Get("/MSH-10"), fields.Get("/MSA-2"));
        Assert.NotEqual(result.Get("/MSH-10"), fields.Get("/MSH-10"));
    }

    [Theory]
    [InlineData("PRELIMINARY")]
    [InlineData("CORRECTED")]
    [InlineData("RETRACTED")]
    [InlineData("QC")]
    [InlineData("UNKNOWN")]
    public void UnapprovedSourceStatusesHoldBothFormats(string status) =>
        HoldBoth(Capture with { Source = Capture.Source with { Status = status } }, InteropHold.IneligibleSource);

    [Fact]
    public void UnapprovedCodeUnitContextRevisionAndPrecisionHoldBothFormats()
    {
        HoldBoth(Capture with { Revision = 2 }, InteropHold.UnsupportedRevision);
        HoldBoth(Capture with { Panel = Capture.Panel with { Code = "UNAPPROVED" } }, InteropHold.UnapprovedMapping);
        HoldBoth(Capture with { Source = Capture.Source with { MappingVersion = "3.0.0" } }, InteropHold.UnapprovedMapping);
        HoldBoth(Capture with { Context = Capture.Context with { Identifier = Capture.Context.Identifier with { Type = "SPECIMEN" } } },
            InteropHold.UnapprovedContext);
        HoldBoth(Capture with { Context = Capture.Context with { Identifier = Capture.Context.Identifier with { Value = "TEST-X\rOBX|INJECT" } } },
            InteropHold.UnapprovedContext);
        HoldBoth(Capture with { Context = Capture.Context with { Subject = new("urn:unapproved", "PATIENT", "TEST-PERSON") } },
            InteropHold.UnapprovedContext);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { SourceField = "X" }), InteropHold.UnapprovedObservation);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { Laterality = "LEFT" }), InteropHold.UnapprovedObservation);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { UnitOriginal = "mm[Hg]" }), InteropHold.UnapprovedUnit);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { UnitProfileDeclared = "1" }), InteropHold.UnapprovedUnit);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { ValueDecimal = "15.00" }), InteropHold.InvalidPrecision);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { ValueOriginal = "1e2", ValueDecimal = "1e2" }), InteropHold.InvalidPrecision);
        HoldBoth(WithFirst(Capture.Panel.Observations[0] with { DecimalScale = 0 }), InteropHold.InvalidPrecision);
        HoldBoth(Capture with { Decision = Capture.Decision with { EvidenceSha256 = new string('0', 64) } }, InteropHold.InvalidProvenance);
        HoldBoth(Capture with { Source = Capture.Source with { Mode = "ON_DEMAND" } }, InteropHold.InvalidProvenance);
        Assert.Equal(InteropHold.InvalidHl7ControlId,
            Assert.IsType<InteropExport.Held>(CanonicalInteropExporter.ExportHl7V251(Capture, "X|Y", MessageTime)).Reason);
        Assert.Equal(InteropHold.InvalidHl7MessageTime,
            Assert.IsType<InteropExport.Held>(CanonicalInteropExporter.ExportHl7V251(Capture, "DC04", MessageTime.AddSeconds(-1))).Reason);
    }

    private static CanonicalCaptureV2 WithFirst(CanonicalCaptureObservationV2 first) =>
        Capture with { Panel = Capture.Panel with { Observations = [first, Capture.Panel.Observations[1]] } };

    private static string? Extension(DomainResource resource, string name) => Assert.IsType<FhirString>(
        Assert.Single(resource.Extension, item => item.Url?.EndsWith("/" + name, StringComparison.Ordinal) == true).Value).Value;

    private static void HoldBoth(CanonicalCaptureV2 value, InteropHold expected)
    {
        Assert.Equal(expected, Assert.IsType<InteropExport.Held>(CanonicalInteropExporter.ExportFhirR4(value)).Reason);
        Assert.Equal(expected, Assert.IsType<InteropExport.Held>(CanonicalInteropExporter.ExportHl7V251(value, "DC01", MessageTime)).Reason);
    }

    private static InteropExport.Ready Ready(InteropExport value, string expected)
    {
        var result = Assert.IsType<InteropExport.Ready>(value);
        Assert.Equal(expected, result.ContentType);
        return result;
    }

    private static byte[] Read(string fixture) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", fixture));

    private sealed record ExpectedExports(FhirFixture Fhir, Hl7Fixture Hl7);
    private sealed record FhirFixture(string[] ResourceTypes, string CodeSystem, string Panel, string[] Codes,
        string[] QuantityLexemes, string[] OriginalLexemes);
    private sealed record Hl7Fixture(string RecordVersion, string MessageControlId, string Panel, string OrderNamespace,
        string[] Codes, string[] NumericLexemes, string AssignedStatus);
}
