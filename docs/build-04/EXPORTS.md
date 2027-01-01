# Reference capture exports

The reference exporter reads a destination-authorized `CanonicalCaptureV2`
representation. Callers obtain the immutable revision through the existing
scoped consumer API before exporting. The library does not fetch records,
authenticate destinations, deliver messages, or write application receipts.

The embedded [reference approval](../../src/DeviceConnect.Interop/Approvals/reference-capture-2.0.0.json)
applies only to synthetic revision 1 records from the V2 reference capture
mapping, with exact order issuer, panel, source fields and FINAL status. It
defines local synthetic codes for the panel and the two observations. It does
not assign LOINC, UCUM, anatomy or a unit. A supplied unit, unknown code,
unapproved namespace, uncertain source state or incorrect provenance returns a
typed hold without an export payload. No clinical significance, reference
range, abnormal flag or interpretation is inferred.

| Input | FHIR R4 | HL7 v2.5.1 |
|---|---|---|
| Qualified original order | Logical `ServiceRequest` reference on the report and observations | OBR-2 qualified by the approved local order namespace |
| Approved synthetic subject when supplied | Logical `Patient` reference by original identifier | Held because the canonical record does not carry the required PID-5 patient name |
| No subject in the canonical source | No subject reference | The optional patient group is absent |
| Approved panel and original FINAL state | `DiagnosticReport`, two `Observation` resources, each with `final` | ORU^R01 with OBR-4 and OBR-25, and two OBX segments with NM type and final status |
| Numeric source precision | Decimal JSON preserves scale. Leading integer zeroes required for lexical fidelity remain in an original-lexeme extension | OBX-5 carries the exact numeric lexeme |
| Original device-asserted capture time | Effective date/time only when present | OBR-7 and OBX-14 only when present |
| Original IDs, timestamps and package provenance | `Provenance` for report and observations, with the checked-in exporter approval, source and parser lineage, evaluation and qualified context | OBR-associated NTE entries for the same provenance |
| Specimen, corrections, retractions, DICOM/PACS or artifacts | No mapping for these inputs | No mapping for these inputs |

The FHIR output is a collection Bundle with stable resource URLs under a
non-routable reference namespace. It carries no server transaction directives
and creates no Patient or ServiceRequest resource. The identifier system and
extension URLs belong to this synthetic reference profile. No external
implementation guide or terminology certification is claimed.
[Observation](https://hl7.org/fhir/R4/observation.html) · [DiagnosticReport](https://hl7.org/fhir/R4/diagnosticreport.html) · [Provenance](https://hl7.org/fhir/R4/provenance.html) · [Logical references](https://hl7.org/fhir/R4/references.html#logical) · [R4 decimal](https://hl7.org/fhir/R4/datatypes.html#decimal)

The HL7 output is an unframed ASCII ER7 message with carriage-return
terminators, training processing ID and original acknowledgment mode. The
caller supplies a stable persisted control ID and an explicit message creation
timestamp with millisecond precision. MSA-2 echoes outgoing MSH-10. AA, AE and
AR are protocol outcomes and alone do not establish the destination’s durable
application receipt. Transport framing, retries and durable receiving evidence
are the responsibility of the authorized integration route.
[HL7 v2.5.1 control and ACK](https://hl7.eu/HL7v2x/v251/std251/ch02.html) · [PID](https://hl7.eu/HL7v2x/v251/std251/ch03.html) · [ORU and observation reporting](https://hl7.eu/HL7v2x/v251/std251/ch07.html)

The [checked-in synthetic input and expected export vectors](../../tests/Interop.Tests/Fixtures)
are verified by tests against the pinned Firely R4 6.10.0 strict POCO structural
deserializer and nHapi V251 3.2.4 message model. The tests check original
precision, reference targets, absent fields, distinct timestamps, exact
provenance, negative mappings and ACK control ID correlation. These parser
fixtures cover the reference subset. Partner profiles, deployed MLLP behavior,
artifact authorization and correction lineage require separate evidence.
[Firely R4 package](https://www.nuget.org/packages/Hl7.Fhir.R4/6.10.0) · [Firely structural parser](https://docs.fire.ly/projects/Firely-NET-SDK/en/sdk6/parsing/system-text-json-deserialization.html) · [nHapi V251](https://www.nuget.org/packages/NHapi.Model.V251/3.2.4)

Run the suite in the Build 04 verification batch with
`dotnet test tests/Interop.Tests/Interop.Tests.csproj -c Release --no-restore`
after a locked restore.
