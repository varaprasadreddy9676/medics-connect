using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

var connectionString = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN") ??
    throw new InvalidOperationException("Supply a disposable test PostgreSQL database.");
var fixture = new ReviewFixture(connectionString);
var issuance = args is ["--issuance"];
await fixture.InitializeAsync(issuance);

await using var runtime = NpgsqlDataSource.Create(fixture.RuntimeConnectionString);
var store = new ReviewStore(runtime);
if (issuance)
{
    await IssuanceSmoke.VerifyAsync(store, fixture.SiteA, fixture.SiteB);
    return;
}
var primary = fixture.SiteA;
var foreign = fixture.SiteB;
var operations = await store.ScopedAsync(primary.HumanActor with { Scopes = ["ops:read"] }, "ops:read", "HUMAN",
    (tx, p) => ReviewStore.OperationalHealthAsync(tx, p, default), default);
Expect(operations, 200);
var health = operations.Payload!.Value;
if (health.GetProperty("acquisition").GetProperty("lastReceiptAtUtc").ValueKind != JsonValueKind.String)
    throw new InvalidOperationException("V1 acquisition evidence is unavailable.");
foreach (var group in new[] { "captureCommands", "capturePolicy", "relayOutcomes", "directDelivery" })
{
    var optional = health.GetProperty(group);
    if (optional.GetProperty("availability").GetString() != "UNAVAILABLE" || optional.GetProperty("counts").GetArrayLength() != 0)
        throw new InvalidOperationException("A missing evidence source must be unavailable rather than an observed zero.");
}
var captureAcquisition = health.GetProperty("captureAcquisition");
if (captureAcquisition.GetProperty("availability").GetString() != "UNAVAILABLE" ||
    new[] { "pending", "leased", "held", "oldestPendingAgeSeconds" }.Any(name =>
        captureAcquisition.GetProperty(name).ValueKind != JsonValueKind.Null))
    throw new InvalidOperationException("An unavailable V2 parse journal must not publish observed counts.");
var missingContext = await Detail(primary);
Expect(missingContext, 200);
ExpectReason(missingContext, "CONTEXT_UNMATCHED");
Expect(await ReadResult(primary, primary.Raw), 404);
await fixture.AssertDecisionCountAsync(0);
var matching = new Identifier("urn:dc:demo:order", "TEST-ORDER-1001");
var context = new ContextRequest("1.0", primary.Facility.ToString(), matching, null, "1", "ACTIVE");
var wrongIssuer = await WriteContext(primary, context with { Identifier = matching with { System = "urn:dc:other:order" } },
    "wrong-issuer");
Expect(wrongIssuer, 201);
ExpectReason(await Detail(primary), "CONTEXT_UNMATCHED");
var written = await WriteContext(primary, context, "ctx-1");
Expect(written, 201);
var contextId = written.Payload!.Value.GetProperty("contextId").GetString()!;
Expect(await WriteContext(primary, context, "ctx-1"), 200);
Expect(await WriteContext(primary, context with { State = "CANCELLED" }, "ctx-1"), 409);
Expect(await WriteContext(foreign, context, "foreign"), 403);

var approval = new ApproveRequest("1.0", 1, contextId, 1, "Synthetic source evidence verified.");
Expect(await Approve(primary, primary.Raw, approval with
{
    ContextId = wrongIssuer.Payload!.Value.GetProperty("contextId").GetString()!
}, "same-identifier-wrong-issuer"), 422);
Expect(await Approve(foreign, primary.Raw, approval, "foreign-approve"), 404);
Expect(await Approve(primary, primary.Raw, approval with { ContextId = Guid.NewGuid().ToString() }, "wrong-context"), 422);
Expect(await Approve(primary, primary.Raw, approval, "wrong-context"), 409);
Expect(await Approve(primary, primary.Raw, approval with { ExpectedVersion = 2 }, "stale"), 409);
Expect(await store.ScopedAsync(primary.DestinationActor, "technical:approve", "HUMAN",
    (tx, p) => ReviewStore.ApproveAsync(tx, p, primary.Raw, approval, "forbidden", default), default), 403);

Expect(await WriteContext(primary, context with { State = "CANCELLED", SourceVersion = "2" }, "cancel"), 201);
Expect(await Approve(primary, primary.Raw, approval, "invalid-after-cancel"), 422);
ExpectReason(await Detail(primary), "CONTEXT_CANCELLED");
Expect(await WriteContext(primary, context with { SourceVersion = "3" }, "reactivate"), 201);
Expect(await Approve(primary, primary.Raw, approval, "stale-active-context"), 422);
approval = approval with { ContextVersion = 3 };

await fixture.InjectApprovalFailureAsync();
try
{
    await Approve(primary, primary.Raw, approval, "rollback");
    throw new InvalidOperationException("Injected delivery failure did not roll back approval.");
}
catch (PostgresException exception) when (exception.SqlState == "P0001") { }
await fixture.ClearApprovalFailureAsync();
await fixture.AssertDecisionCountAsync(0);

var concurrent = await Task.WhenAll(Approve(primary, primary.Raw, approval, "approve-a"),
    Approve(primary, primary.Raw, approval, "approve-b"));
if (concurrent.Count(a => a.Status == 201) != 1 || concurrent.Count(a => a.Status == 409) != 1)
    throw new InvalidOperationException("Expected one approval and one version conflict.");
var accepted = concurrent.Single(a => a.Status == 201).Payload!.Value;
var winner = concurrent[0].Status == 201 ? "approve-a" : "approve-b";
var approvalReplay = await Approve(primary, primary.Raw, approval, winner);
Expect(approvalReplay, 200);
if (approvalReplay.Payload is not { } repeated ||
    repeated.GetProperty("eventId").GetGuid() != accepted.GetProperty("eventId").GetGuid() ||
    repeated.GetProperty("resultId").GetGuid() != accepted.GetProperty("resultId").GetGuid())
    throw new InvalidOperationException("Approval replay changed its result or event identity.");
await fixture.AssertDecisionCountAsync(1);

var resultId = accepted.GetProperty("resultId").GetGuid();
var eventId = accepted.GetProperty("eventId").GetGuid();
Expect(await ReadResult(foreign, resultId), 404);
var representation = await ReadResult(primary, resultId);
Expect(representation, 200);
var result = representation.Payload!.Value;
var observations = result.GetProperty("observations");
if (observations[0].GetProperty("laterality").GetString() != "right" ||
    observations[1].GetProperty("laterality").GetString() != "left" ||
    observations[0].GetProperty("valueOriginal").GetString() != "15.0" ||
    observations[1].GetProperty("valueOriginal").GetString() != "16.00" ||
    observations.EnumerateArray().Any(observation => observation.GetProperty("unitOriginal").ValueKind != JsonValueKind.Null ||
        observation.GetProperty("unitProfileDeclared").GetString() != "mmHg") ||
    result.GetProperty("provenance").GetProperty("sourceObservedAt").ValueKind != JsonValueKind.Null)
    throw new InvalidOperationException("Result changes original precision, laterality, source time or wire units.");

var receipt = new ConsumerReceiptRequest("1.0", eventId.ToString(), resultId.ToString(), 1,
    Guid.NewGuid().ToString(), "APPLICATION_CONFIRMED", "synthetic-commit", WireJson.Utc(DateTimeOffset.UtcNow));
Expect(await ReportReceipt(foreign, receipt), 404);
var otherRecipient = await fixture.AddOtherDestinationActorAsync(primary);
Expect(await ReportReceipt(primary with { DestinationActor = otherRecipient }, receipt), 404);
Expect(await ReportReceipt(primary, receipt with { EventId = Guid.NewGuid().ToString("D") }), 404);
Expect(await ReportReceipt(primary, receipt with { ResultId = Guid.NewGuid().ToString("D") }), 404);
var unknown = receipt with { ReceiptId = Guid.NewGuid().ToString(), Outcome = "UNCERTAIN", ExternalCommitRef = null };
Expect(await ReportReceipt(primary, unknown), 201);
await fixture.AssertAmbiguousAsync(eventId, expected: true);
Expect(await ReportReceipt(primary, receipt), 201);
await fixture.AssertAmbiguousAsync(eventId, expected: false);
Expect(await ReportReceipt(primary, receipt), 200);
Expect(await ReportReceipt(primary, receipt with { ExternalCommitRef = "conflicting-ref" }), 409);
Expect(await ReportReceipt(primary, receipt with { ReceiptId = Guid.NewGuid().ToString() }), 409);

var rejectContext = await WriteContext(foreign, context with { FacilityId = foreign.Facility.ToString("D") }, "rejected-context");
Expect(rejectContext, 201);
var rejectedApproval = await Approve(foreign, foreign.Raw, approval with
{
    ContextId = rejectContext.Payload!.Value.GetProperty("contextId").GetString()!, ContextVersion = 1
}, "reject-target-approval");
Expect(rejectedApproval, 201);
var rejectedResult = rejectedApproval.Payload!.Value;
var rejected = receipt with
{
    EventId = rejectedResult.GetProperty("eventId").GetGuid().ToString("D"),
    ResultId = rejectedResult.GetProperty("resultId").GetGuid().ToString("D"),
    ReceiptId = Guid.NewGuid().ToString("D"), Outcome = "APPLICATION_REJECTED", ExternalCommitRef = null
};
Expect(await ReportReceipt(foreign, rejected), 201);
Expect(await ReportReceipt(foreign, rejected), 200);
Expect(await ReportReceipt(foreign, rejected with
{
    ReceiptId = Guid.NewGuid().ToString("D"), Outcome = "APPLICATION_CONFIRMED", ExternalCommitRef = "conflicting-commit"
}), 409);
await fixture.AssertRejectedAsync(Guid.Parse(rejected.EventId));
Console.WriteLine("Device Connect exact-context, approval rollback, tenant scope and application receipt smoke passed.");

Task<Reply> WriteContext(Site site, ContextRequest request, string key) =>
    store.ScopedAsync(site.ContextActor, "context:write", "CONTEXT_CLIENT",
        (tx, p) => ReviewStore.PutContextAsync(tx, p, request, key, default), default);
Task<Reply> Approve(Site site, Guid id, ApproveRequest request, string key) =>
    store.ScopedAsync(site.HumanActor, "technical:approve", "HUMAN",
        (tx, p) => ReviewStore.ApproveAsync(tx, p, id, request, key, default), default);
Task<Reply> Detail(Site site) =>
    store.ScopedAsync(site.HumanActor, "technical:review", "HUMAN",
        (tx, p) => ReviewStore.DetailAsync(tx, p, site.Raw, default), default);
Task<Reply> ReadResult(Site site, Guid id) =>
    store.ScopedAsync(site.DestinationActor, "results:read", "DESTINATION_CLIENT",
        (tx, p) => ReviewStore.ResultAsync(tx, p, id, 1, default), default);
Task<Reply> ReportReceipt(Site site, ConsumerReceiptRequest request) =>
    store.ScopedAsync(site.DestinationActor, "receipts:write", "DESTINATION_CLIENT",
        (tx, p) => ReviewStore.RecordReceiptAsync(tx, p, request, default), default);

static void ExpectReason(Reply reply, string reason)
{
    var payload = reply.Payload ?? throw new InvalidOperationException("Review detail unavailable.");
    if (payload.GetProperty("state").GetString() != "HELD" ||
        payload.GetProperty("reason").GetString() != reason)
        throw new InvalidOperationException("Review does not show the exact context hold.");
}

static void Expect(Reply reply, int status)
{
    if (reply.Status != status)
        throw new InvalidOperationException($"Expected {status}, received {reply.Status} ({reply.Code}).");
}
