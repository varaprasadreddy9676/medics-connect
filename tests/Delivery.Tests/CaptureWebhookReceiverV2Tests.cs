using System.Text.Json;
using DeviceConnect.Consumer.Sample;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace DeviceConnect.Delivery.Tests;

public sealed class CaptureWebhookReceiverV2Tests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

    [Fact]
    public async Task ExactScopedEligibleCaptureIsFetchedAndStaged()
    {
        var fixture = MakeFixture();
        CaptureWebhookAdmissionV2? staged = null;
        var reads = 0;
        var handler = new CaptureWebhookReceiverV2(fixture.Scope, new FixedClock(Now),
            (item, _) =>
            {
                Assert.Equal(fixture.Event, item);
                reads++;
                return Task.FromResult<byte[]?>(fixture.Representation);
            },
            (admission, _) =>
            {
                staged = admission;
                return Task.FromResult(true);
            });
        var context = Request(fixture, Now);

        var response = await handler.ReceiveAsync(context.Request, CancellationToken.None);

        Assert.Equal(StatusCodes.Status204NoContent, ((IStatusCodeHttpResult)response).StatusCode);
        Assert.Equal(1, reads);
        Assert.Same(fixture.Event, staged!.Event);
        Assert.Equal(fixture.Representation, staged.Representation);
        Assert.Equal(fixture.EventBytes, staged.EventBytes);
        Assert.Equal(WireJson.Sha256(fixture.EventBytes), staged.EventSha256);
        Assert.Equal(fixture.AttemptId.ToString("D"), staged.AttemptId);
    }

    [Fact]
    public async Task WrongAudienceOrBadSignatureIsRefusedBeforeCloudFetch()
    {
        var fixture = MakeFixture();
        var reads = 0;
        var handler = new CaptureWebhookReceiverV2(fixture.Scope, new FixedClock(Now),
            (_, _) =>
            {
                reads++;
                return Task.FromResult<byte[]?>(fixture.Representation);
            }, (_, _) => Task.FromResult(true));
        var wrongAudience = Request(fixture, Now);
        wrongAudience.Request.Headers["X-DC-Audience"] = Guid.NewGuid().ToString("D");

        var wrongScopeResponse = await handler.ReceiveAsync(wrongAudience.Request, CancellationToken.None);
        var invalidSignature = Request(fixture, Now);
        invalidSignature.Request.Headers[WebhookHeaders.SignatureName] = "v2=" + new string('0', 64);
        var signatureResponse = await handler.ReceiveAsync(invalidSignature.Request, CancellationToken.None);

        Assert.Equal(StatusCodes.Status401Unauthorized, ((IStatusCodeHttpResult)wrongScopeResponse).StatusCode);
        Assert.Equal(StatusCodes.Status401Unauthorized, ((IStatusCodeHttpResult)signatureResponse).StatusCode);
        Assert.Equal(0, reads);
    }

    [Fact]
    public async Task WrongContextOrHeldRevisionNeverStages()
    {
        var fixture = MakeFixture();
        var reads = 0;
        var stages = 0;
        var handler = new CaptureWebhookReceiverV2(fixture.Scope, new FixedClock(Now),
            (_, _) =>
            {
                reads++;
                return Task.FromResult<byte[]?>(fixture.Representation);
            }, (_, _) =>
            {
                stages++;
                return Task.FromResult(true);
            });
        var wrongContext = WithCapture(fixture, fixture.Capture with
        {
            Context = fixture.Capture.Context with { IssuanceId = Guid.NewGuid() }
        });
        var held = WithCapture(fixture, fixture.Capture with
        {
            Decision = fixture.Capture.Decision with { Disposition = "HELD" }
        });

        var contextResponse = await handler.ReceiveAsync(Request(wrongContext, Now).Request, CancellationToken.None);
        var heldResponse = await handler.ReceiveAsync(Request(held, Now).Request, CancellationToken.None);

        Assert.Equal(StatusCodes.Status409Conflict, ((IStatusCodeHttpResult)contextResponse).StatusCode);
        Assert.Equal(StatusCodes.Status409Conflict, ((IStatusCodeHttpResult)heldResponse).StatusCode);
        Assert.Equal(2, reads);
        Assert.Equal(0, stages);
    }

    [Fact]
    public async Task DuplicateAudienceHeaderIsRejected()
    {
        var fixture = MakeFixture();
        var reads = 0;
        var handler = new CaptureWebhookReceiverV2(fixture.Scope, new FixedClock(Now),
            (_, _) =>
            {
                reads++;
                return Task.FromResult<byte[]?>(fixture.Representation);
            }, (_, _) => Task.FromResult(true));
        var context = Request(fixture, Now);
        context.Request.Headers["X-DC-Audience"] = new[]
        {
            fixture.Scope.DestinationId.ToString("D"), fixture.Scope.DestinationId.ToString("D")
        };

        var response = await handler.ReceiveAsync(context.Request, CancellationToken.None);

        Assert.Equal(StatusCodes.Status401Unauthorized, ((IStatusCodeHttpResult)response).StatusCode);
        Assert.Equal(0, reads);
    }

    private static DefaultHttpContext Request(Fixture fixture, DateTimeOffset now)
    {
        var context = new DefaultHttpContext();
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = fixture.EventBytes.Length;
        context.Request.Body = new MemoryStream(fixture.EventBytes);
        var signed = AudienceWebhookV2.Sign(fixture.EventBytes, fixture.Scope.Audience,
            fixture.Event.EventId.ToString("D"), fixture.AttemptId.ToString("D"), fixture.Scope.KeyId,
            fixture.Scope.Key, now);
        context.Request.Headers["X-DC-Tenant-Id"] = signed.Scope.TenantId.ToString("D");
        context.Request.Headers["X-DC-Facility-Id"] = signed.Scope.FacilityId.ToString("D");
        context.Request.Headers["X-DC-Route-Id"] = signed.Scope.RouteId.ToString("D");
        context.Request.Headers["X-DC-Audience"] = signed.Scope.DestinationId.ToString("D");
        context.Request.Headers[WebhookHeaders.EventIdName] = signed.EventId;
        context.Request.Headers[WebhookHeaders.AttemptIdName] = signed.AttemptId;
        context.Request.Headers[WebhookHeaders.TimestampName] = signed.Timestamp;
        context.Request.Headers[WebhookHeaders.KeyIdName] = signed.KeyId;
        context.Request.Headers[WebhookHeaders.SignatureName] = signed.Signature;
        return context;
    }

    private static Fixture MakeFixture()
    {
        var scope = new CaptureWebhookScopeV2(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            "direct-test", Key, Guid.NewGuid(), 1, Guid.NewGuid(), "https://his.invalid", "TEST-ORDER-1");
        var resultId = Guid.NewGuid();
        var eventId = Guid.NewGuid();
        var attemptId = Guid.NewGuid();
        var context = new CanonicalCaptureContextV2(scope.ContextId, scope.IssuanceId, scope.ContextRevision,
            "1", new string('a', 64), new(scope.Issuer, "ORDER", scope.ExternalIdentifier), null);
        var capture = new CanonicalCaptureV2("2.0", resultId, 1, "SYNTHETIC_CAPTURE", context,
            new("REFERENCE_CAPTURE", [CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", "15.0")]),
            new(Guid.NewGuid(), Guid.NewGuid(), "TEST-MESSAGE", "COMPLETE", "ON_DEMAND", Guid.NewGuid(), Guid.NewGuid(),
                Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "1", "1", new string('b', 64), new string('c', 64),
                Guid.NewGuid(), "1.0", new string('d', 64), new string('e', 64), "1.0", new string('f', 64),
                new("UNAVAILABLE", null, null), WireJson.Utc(Now), WireJson.Utc(Now)),
            new("TECHNICALLY_ELIGIBLE", Guid.NewGuid(), new string('b', 64), Guid.NewGuid(), 1, Guid.NewGuid(), "APPROVED", WireJson.Utc(Now)));
        var representation = Serialize(capture);
        var item = new CanonicalCaptureEventV2("2.0", eventId, scope.DestinationId, "1",
            CanonicalCaptureEventV2.EligibleEventType, resultId, 1, WireJson.Sha256(representation),
            CanonicalCaptureEventV2.PathFor(resultId, 1), WireJson.Utc(Now));
        return new Fixture(scope, item, Serialize(item), capture, representation, attemptId);
    }

    private static Fixture WithCapture(Fixture fixture, CanonicalCaptureV2 capture)
    {
        var representation = Serialize(capture);
        var item = fixture.Event with { RepresentationSha256 = WireJson.Sha256(representation) };
        return fixture with { Event = item, EventBytes = Serialize(item), Representation = representation };
    }

    private static byte[] Serialize<T>(T item) => JsonSerializer.SerializeToUtf8Bytes(item, WireJson.Options);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed record Fixture(CaptureWebhookScopeV2 Scope, CanonicalCaptureEventV2 Event, byte[] EventBytes,
        CanonicalCaptureV2 Capture, byte[] Representation, Guid AttemptId);
}
