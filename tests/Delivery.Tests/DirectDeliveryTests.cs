using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DeviceConnect.Cloud.Dispatcher;
using DeviceConnect.Consumer.Sample;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace DeviceConnect.Delivery.Tests;

public sealed class DirectDeliveryTests : IDisposable
{
    private const string EventId = "018f0d01-0000-4000-8000-000000000333";
    private const string AttemptId = "018f0d01-0000-4000-8000-000000000555";
    private const string ResultId = "018f0d01-0000-4000-8000-000000000111";
    private const string KeyId = "synthetic-vector-only";
    private const string Vector = """
        {"specversion":"1.0","id":"018f0d01-0000-4000-8000-000000000333","source":"urn:deviceconnect:demo","type":"deviceconnect.result.eligible.v1","subject":"results/018f0d01-0000-4000-8000-000000000111","time":"2027-01-01T03:25:30.000Z","datacontenttype":"application/json","data":{"resultId":"018f0d01-0000-4000-8000-000000000111","revision":1,"resourcePath":"/api/v1/results/018f0d01-0000-4000-8000-000000000111/revisions/1"}}
        """;
    private static readonly byte[] VectorBody = Encoding.UTF8.GetBytes(Vector);
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
    private static readonly Uri Origin = new("https://127.0.0.1:7443/");
    private static readonly Uri TokenEndpoint = new("https://127.0.0.1:7444/realms/synthetic/protocol/openid-connect/token");
    private static readonly RouteScope Scope = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
    private readonly string scratch = Directory.CreateTempSubdirectory("dc-delivery-test-").FullName;
    private readonly MutableClock clock = new(DateTimeOffset.FromUnixTimeSeconds(1_798_773_930));

    [Fact]
    public void GoldenSignatureMatchesExactBytesAndRejectsBoundFieldChanges()
    {
        var headers = Sign(VectorBody);
        Assert.Equal("4a1a7bf67b9e48c5958f22b13f69ffdaf7c8daa4c566bb8620ce73057cef60f7", WireJson.Sha256(VectorBody));
        Assert.Equal("1798773930", headers.Timestamp);
        Assert.Equal("v1=bcb3a9302f43f5a20b01dfc20ab3fc4c65353a729e2afc5d4ad48f171c81051f", headers.Signature);
        Assert.True(WebhookSignature.Verify(VectorBody, headers, KeyId, Key, clock.GetUtcNow()));
        Assert.False(WebhookSignature.Verify([..VectorBody, 10], headers, KeyId, Key, clock.GetUtcNow()));
        Assert.False(WebhookSignature.Verify(VectorBody, headers with { EventId = Guid.NewGuid().ToString("D") },
            KeyId, Key, clock.GetUtcNow()));
        Assert.False(WebhookSignature.Verify(VectorBody, headers with { AttemptId = Guid.NewGuid().ToString("D") },
            KeyId, Key, clock.GetUtcNow()));
        Assert.False(WebhookSignature.Verify(VectorBody, headers with { Timestamp = "1798773931" },
            KeyId, Key, clock.GetUtcNow()));
        Assert.False(WebhookSignature.Verify(VectorBody, headers, KeyId, Key, clock.GetUtcNow().AddSeconds(301)));
        Assert.False(WebhookSignature.Verify(VectorBody, headers, "different-route", Key, clock.GetUtcNow()));
    }

    [Fact]
    public void ReferenceEventRequiresRelativeExactAuthorizedResourceAndEligibleRevision()
    {
        var expected = DirectDelivery.ReadEvent(VectorBody);
        Assert.Equal(EventId, expected.Id);
        Assert.Equal(1, expected.Data.Revision);
        var wrong = Vector.Replace(expected.Data.ResourcePath, "/api/v1/different-resource");
        Assert.Throws<InvalidDataException>(() => DirectDelivery.ReadEvent(Encoding.UTF8.GetBytes(wrong)));
        Assert.True(DirectDelivery.IsExactEligibleRevision(RevisionBody(expected.Data.ResultId, expected.Data.Revision), expected.Data));
        Assert.False(DirectDelivery.IsExactEligibleRevision(RevisionBody(expected.Data.ResultId, 2), expected.Data));
        Assert.False(DirectDelivery.IsExactEligibleRevision(RevisionBody(expected.Data.ResultId, 1, "HELD"), expected.Data));
    }

    [Fact]
    public void SyntheticConsumerRefusesIncompleteOrAlteredCanonicalEvidenceBeforeCommit()
    {
        var notice = DirectDelivery.ReadEvent(VectorBody);
        var journal = NewJournal();
        var valid = Revision(ResultId, 1);
        var requiredFieldMissing = JsonSerializer.SerializeToNode(valid, WireJson.Options)!.AsObject();
        requiredFieldMissing["provenance"]!.AsObject().Remove("receiptId");
        var numericOriginal = JsonSerializer.SerializeToNode(valid, WireJson.Options)!.AsObject();
        numericOriginal["observations"]![0]!["valueOriginal"] = 15.0m;
        var right = valid.Observations[0];
        var left = valid.Observations[1];

        byte[][] rejected =
        [
            JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = "1.0", resultId = ResultId, revision = 1, technicalStatus = "ELIGIBLE" }),
            JsonSerializer.SerializeToUtf8Bytes(requiredFieldMissing, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(numericOriginal, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Context = valid.Context with { Match = "AMBIGUOUS" } }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Context = valid.Context with { ContextVersion = 0 } }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Observations = [right with { ValueDecimal = "15" }, left] }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Observations = [right, left with { UnitOriginal = "mmHg" }] }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Observations = [right, right] }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Provenance = valid.Provenance with { RawPayloadSha256 = "" } }, WireJson.Options),
            JsonSerializer.SerializeToUtf8Bytes(valid with { Provenance = valid.Provenance with { SourceObservedAt = valid.Provenance.CloudReceivedAtUtc } }, WireJson.Options),
        ];

        var digest = WireJson.Sha256(VectorBody);
        foreach (var body in rejected)
        {
            Assert.False(DirectDelivery.IsExactEligibleRevision(body, notice.Data));
            Assert.Equal(ConsumerDisposition.Conflict, journal.Record(notice, digest, AttemptId, body));
            Assert.Null(journal.TakeReceipt());
        }

        Assert.Equal(ConsumerDisposition.Committed,
            journal.Record(notice, digest, AttemptId, JsonSerializer.SerializeToUtf8Bytes(valid, WireJson.Options)));
    }

    [Theory]
    [InlineData(HttpStatusCode.NoContent, SendOutcome.TransportAccepted)]
    [InlineData(HttpStatusCode.TooManyRequests, SendOutcome.RateLimited)]
    [InlineData(HttpStatusCode.ServiceUnavailable, SendOutcome.RemoteFailure)]
    [InlineData(HttpStatusCode.TemporaryRedirect, SendOutcome.Rejected)]
    public async Task WebhookSendsExactStableBodyAndDoesNotConfuseTransportWithApplication(
        HttpStatusCode status, SendOutcome expected)
    {
        var requests = 0;
        using var http = new HttpClient(new HttpStub(async (request, cancellationToken) =>
        {
            requests++;
            Assert.Equal(new Uri(Origin, DirectDelivery.EventPath), request.RequestUri);
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(VectorBody, await request.Content!.ReadAsByteArrayAsync(cancellationToken));
            Assert.Equal(EventId, request.Headers.GetValues(WebhookHeaders.EventIdName).Single());
            Assert.Equal(AttemptId, request.Headers.GetValues(WebhookHeaders.AttemptIdName).Single());
            Assert.Equal(Sign(VectorBody).Signature, request.Headers.GetValues(WebhookHeaders.SignatureName).Single());

            var response = new HttpResponseMessage(status);
            if (status == HttpStatusCode.TooManyRequests)
            {
                response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(9));
            }

            return response;
        }));

        var sender = new WebhookSender(http, Origin, KeyId, Key, clock);
        var outcome = await sender.SendAsync(CreateLease(), CancellationToken.None);
        Assert.Equal(expected, outcome.Outcome);
        Assert.Equal(1, requests);
        Assert.Equal(expected is SendOutcome.TransportAccepted or SendOutcome.RemoteFailure, outcome.MayHaveApplied);
        Assert.Equal(expected is SendOutcome.RateLimited or SendOutcome.RemoteFailure, outcome.Retryable);
        if (status == HttpStatusCode.TooManyRequests)
        {
            Assert.Equal(TimeSpan.FromSeconds(9), outcome.RetryAfter);
        }
    }

    [Fact]
    public async Task UnapprovedOriginAndKeyRefuseNetworkBeforeSubmission()
    {
        using var http = new HttpClient(new HttpStub((_, _) => throw new InvalidOperationException("No request is permitted.")));
        var sender = new WebhookSender(http, Origin, KeyId, Key, clock);
        var wrong = CreateLease() with { ApprovedOrigin = "https://127.0.0.1:7000/" };
        Assert.Equal(SendOutcome.RouteRefused, (await sender.SendAsync(wrong, CancellationToken.None)).Outcome);
        Assert.Equal(SendOutcome.RouteRefused, (await sender.SendAsync(
            CreateLease() with { KeyId = "different" }, CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task ReceiverRejectsTamperedSignatureBeforeFetchingOrCreatingApplicationReceipt()
    {
        var database = NewJournal();
        using var cannotSend = new HttpClient(new HttpStub((_, _) =>
            throw new InvalidOperationException("Rejected notification must not invoke network clients.")));
        using var auth = new ClientCredentials(cannotSend, TokenEndpoint, "source", "synthetic-test", clock);
        var receiver = new WebhookReceiver(database, new CloudConsumerClient(cannotSend, auth, clock), KnownKeys(), clock);

        var response = await receiver.ReceiveAsync(PrepareRequest([..VectorBody, 10], Sign(VectorBody)), CancellationToken.None);
        Assert.Equal(401, Assert.IsAssignableFrom<IStatusCodeHttpResult>(response).StatusCode);
        Assert.Null(database.TakeReceipt());
    }

    [Fact]
    public async Task ApplicationCommitSurvivesRestartAndLostReceiptRetriesIdenticalBytes()
    {
        var journal = NewJournal();
        var tokenCalls = 0;
        var reads = 0;
        var posted = new List<byte[]>();
        using var identity = new HttpClient(new HttpStub(async (request, cancellationToken) =>
        {
            tokenCalls++;
            Assert.Equal(TokenEndpoint, request.RequestUri);
            Assert.Equal("grant_type=client_credentials&client_id=source&client_secret=synthetic-test",
                await request.Content!.ReadAsStringAsync(cancellationToken));
            return Json(HttpStatusCode.OK, new { access_token = "synthetic.consumer.token", token_type = "Bearer", expires_in = 60 });
        }));
        using var cloud = new HttpClient(new HttpStub(async (request, cancellationToken) =>
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("synthetic.consumer.token", request.Headers.Authorization?.Parameter);
            if (request.Method == HttpMethod.Get)
            {
                reads++;
                Assert.Equal(DirectDelivery.ResultPath(ResultId, 1), request.RequestUri?.AbsolutePath);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(RevisionBody(ResultId, 1)),
                }.WithJsonContentType();
            }

            Assert.Equal(DirectDelivery.ReceiptPath, request.RequestUri?.AbsolutePath);
            var bytes = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            posted.Add(bytes);
            if (posted.Count == 1)
            {
                throw new HttpRequestException("Synthetic response loss after accepting the receipt.");
            }

            var receipt = Assert.IsType<ApplicationReceipt>(JsonSerializer.Deserialize<ApplicationReceipt>(bytes, WireJson.Options));
            return Json(HttpStatusCode.OK, new AcceptedReceipt(
                receipt.ReceiptId, receipt.EventId, receipt.ResultId, receipt.Revision, receipt.Outcome, WireJson.Utc(clock.GetUtcNow())));
        })) { BaseAddress = Origin };
        using var tokens = new ClientCredentials(identity, TokenEndpoint, "source", "synthetic-test", clock);
        var cloudClient = new CloudConsumerClient(cloud, tokens, clock);
        var receiver = new WebhookReceiver(journal, cloudClient, KnownKeys(), clock);
        var response = await receiver.ReceiveAsync(PrepareRequest(VectorBody, Sign(VectorBody)), CancellationToken.None);
        Assert.Equal(204, Assert.IsAssignableFrom<IStatusCodeHttpResult>(response).StatusCode);

        var first = Assert.IsType<ReceiptWork>(journal.TakeReceipt());
        Assert.Equal("APPLICATION_CONFIRMED", first.Receipt.Outcome);
        var drop = await cloudClient.ReportAsync(first, CancellationToken.None);
        Assert.False(drop.Confirmation);
        Assert.False(drop.PermanentRefusal);
        Assert.True(journal.FinishReceipt(first, drop));

        clock.Advance(TimeSpan.FromSeconds(3));
        var restarted = NewJournal();
        var next = Assert.IsType<ReceiptWork>(restarted.TakeReceipt());
        Assert.Equal(first.Receipt, next.Receipt);
        Assert.Equal(first.Body, next.Body);
        var accepted = await cloudClient.ReportAsync(next, CancellationToken.None);
        Assert.True(accepted.Confirmation);
        Assert.True(restarted.FinishReceipt(next, accepted));
        Assert.Null(restarted.TakeReceipt());

        var restartedReceiver = new WebhookReceiver(restarted, cloudClient, KnownKeys(), clock);
        var replaySignature = WebhookSignature.Sign(VectorBody, EventId, Guid.NewGuid().ToString("D"), KeyId, Key, clock.GetUtcNow());
        var replay = await restartedReceiver.ReceiveAsync(PrepareRequest(VectorBody, replaySignature), CancellationToken.None);
        Assert.Equal(204, Assert.IsAssignableFrom<IStatusCodeHttpResult>(replay).StatusCode);
        Assert.Equal(first.Receipt, restarted.TakeReceipt()?.Receipt);
        Assert.Equal(1, reads);
        Assert.Equal(1, tokenCalls);
        Assert.Equal(2, posted.Count);
        Assert.Equal(posted[0], posted[1]);
    }

    [Fact]
    public void StaleRevisionAndChangedBodyCannotOverwriteCommittedResult()
    {
        var journal = NewJournal();
        var message = DirectDelivery.ReadEvent(VectorBody);
        var newer = message with { Data = new EventData(ResultId, 2, DirectDelivery.ResultPath(ResultId, 2)) };
        Assert.Equal(ConsumerDisposition.Committed,
            journal.Record(newer, WireJson.Sha256(VectorBody), AttemptId, RevisionBody(ResultId, 2)));
        Assert.Equal(ConsumerDisposition.Conflict,
            journal.Record(newer, new string('0', 64), Guid.NewGuid().ToString("D"), RevisionBody(ResultId, 2)));
        var oldOtherEvent = message with { Id = Guid.NewGuid().ToString("D") };
        Assert.Equal(ConsumerDisposition.Conflict,
            journal.Record(oldOtherEvent, new string('1', 64), Guid.NewGuid().ToString("D"), RevisionBody(ResultId, 1)));
        Assert.Equal(2, journal.TakeReceipt()?.Receipt.Revision);
    }

    [Fact]
    public void ExpiredReceiptLeaseCannotDowngradeNewerConfirmedAttempt()
    {
        var journal = NewJournal();
        var message = DirectDelivery.ReadEvent(VectorBody);
        Assert.Equal(ConsumerDisposition.Committed,
            journal.Record(message, WireJson.Sha256(VectorBody), AttemptId, RevisionBody(ResultId, 1)));

        var original = Assert.IsType<ReceiptWork>(journal.TakeReceipt());
        clock.Advance(TimeSpan.FromSeconds(31));
        var newer = Assert.IsType<ReceiptWork>(NewJournal().TakeReceipt());
        Assert.Equal(original.Receipt, newer.Receipt);
        Assert.NotEqual(original.Lease, newer.Lease);
        Assert.False(journal.FinishReceipt(original, new ReceiptReport(false, true, "REFUSED")));
        Assert.True(journal.FinishReceipt(newer, new ReceiptReport(true, false)));
        Assert.Null(journal.TakeReceipt());
    }

    private DeliveryLease CreateLease() => new(Scope, Guid.Parse(EventId), Guid.Parse(ResultId), 1,
        DirectDelivery.EligibleEventType, VectorBody, Guid.Parse(AttemptId), 1, 5, clock.GetUtcNow().UtcDateTime.AddMinutes(1),
        true, false, Origin.ToString(), KeyId);

    private WebhookHeaders Sign(byte[] body) => WebhookSignature.Sign(body, EventId, AttemptId, KeyId, Key, clock.GetUtcNow());

    private ConsumerJournal NewJournal() => new(Path.Combine(scratch, "consumer.sqlite"), clock);

    private static IReadOnlyDictionary<string, byte[]> KnownKeys() => new Dictionary<string, byte[]> { [KeyId] = Key };

    private static HttpRequest PrepareRequest(byte[] body, WebhookHeaders headers)
    {
        var request = new DefaultHttpContext().Request;
        request.Body = new MemoryStream(body);
        request.ContentType = "application/json";
        request.ContentLength = body.Length;
        request.Headers[WebhookHeaders.EventIdName] = headers.EventId;
        request.Headers[WebhookHeaders.AttemptIdName] = headers.AttemptId;
        request.Headers[WebhookHeaders.TimestampName] = headers.Timestamp;
        request.Headers[WebhookHeaders.KeyIdName] = headers.KeyId;
        request.Headers[WebhookHeaders.SignatureName] = headers.Signature;
        return request;
    }

    private static byte[] RevisionBody(string resultId, int revision, string status = "ELIGIBLE") =>
        JsonSerializer.SerializeToUtf8Bytes(Revision(resultId, revision) with { TechnicalStatus = status }, WireJson.Options);

    private static EligibleResultV1 Revision(string resultId, int revision)
    {
        const string captured = "2027-01-01T03:25:05.000Z";
        const string approved = "2027-01-01T03:25:30.000Z";
        const string id = "018f0d01-0000-4000-8000-000000000121";
        var digest = new string('1', 64);
        return new EligibleResultV1("1.0", resultId, revision, "ELIGIBLE", "not-supplied",
            new VerifiedResultContextV1(id, 1, "urn:dc:demo:order", "TEST-ORDER-1001", "EXACT_VERIFIED"),
            [
                new ResultObservationV1("iop.right", "right", "R", "15.0", "15.0", null, "mmHg"),
                new ResultObservationV1("iop.left", "left", "L", "16.00", "16.00", null, "mmHg"),
            ],
            new ResultProvenanceV1(id, id, digest, digest, "1.0.0", null, "device-time-not-provided",
                captured, captured, id, id, id, id, approved, digest));
    }

    private static HttpResponseMessage Json<T>(HttpStatusCode status, T document) => new(status)
    {
        Content = JsonContent.Create(document, options: WireJson.Options),
    };

    public void Dispose() => Directory.Delete(scratch, recursive: true);

    private sealed class HttpStub(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> onRequest) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            onRequest(request, cancellationToken);
    }

    private sealed class MutableClock(DateTimeOffset utc) : TimeProvider
    {
        private DateTimeOffset current = utc;

        public override DateTimeOffset GetUtcNow() => current;

        public void Advance(TimeSpan span) => current = current.Add(span);
    }
}

file static class SyntheticResponses
{
    public static HttpResponseMessage WithJsonContentType(this HttpResponseMessage response)
    {
        response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return response;
    }
}
