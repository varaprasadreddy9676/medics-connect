using DeviceConnect.Delivery.Core;
using Xunit;

public sealed class AudienceWebhookV2Tests
{
    private const string Event = "00000000-0000-4000-8000-000000000005";
    private const string Attempt = "00000000-0000-4000-8000-000000000006";
    private static readonly DateTimeOffset Time = DateTimeOffset.FromUnixTimeSeconds(1767225600);
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
    private static readonly AudienceWebhookScopeV2 Scope = new(
        Guid.Parse("00000000-0000-4000-8000-000000000001"), Guid.Parse("00000000-0000-4000-8000-000000000002"),
        Guid.Parse("00000000-0000-4000-8000-000000000003"), Guid.Parse("00000000-0000-4000-8000-000000000004"));

    [Fact]
    public void ExactVectorBindsEveryIdentityAndOriginalByte()
    {
        var body = """{"schemaVersion":"2.0"}"""u8;
        var signature = AudienceWebhookV2.Sign(body, Scope, Event, Attempt, "synthetic-v2", Key, Time);
        Assert.Equal("v2=eefcab919a3b2c8d2c913729718001aedcd86813842b93e12a33573a361b416d", signature.Signature);
        Assert.True(AudienceWebhookV2.Verify(body, signature, Scope, "synthetic-v2", Key, Time.AddSeconds(300)));
        Assert.False(AudienceWebhookV2.Verify(body, signature, Scope, "synthetic-v2", Key, Time.AddSeconds(301)));
        Assert.False(AudienceWebhookV2.Verify(body, signature, Scope, "synthetic-v2", Key, Time.AddSeconds(-301)));
        Assert.False(AudienceWebhookV2.Verify(body, signature, Scope, "revoked-synthetic-v2", Key, Time));
        Assert.False(AudienceWebhookV2.Verify(body, signature with { KeyId = "other" }, Scope, "other", Key, Time));
        Assert.False(AudienceWebhookV2.Verify(body, signature with { AttemptId = Event }, Scope, "synthetic-v2", Key, Time));
        Assert.False(AudienceWebhookV2.Verify(body, signature with { EventId = Attempt }, Scope, "synthetic-v2", Key, Time));
        Assert.False(AudienceWebhookV2.Verify("""{"schemaVersion": "2.0"}"""u8, signature, Scope, "synthetic-v2", Key, Time));

        foreach (var foreign in new[] { Scope with { TenantId = Guid.NewGuid() }, Scope with { FacilityId = Guid.NewGuid() },
            Scope with { RouteId = Guid.NewGuid() }, Scope with { DestinationId = Guid.NewGuid() } })
        {
            Assert.False(AudienceWebhookV2.Verify(body, signature, foreign, "synthetic-v2", Key, Time));
            Assert.False(AudienceWebhookV2.Verify(body, signature with { Scope = foreign }, foreign, "synthetic-v2", Key, Time));
        }
        var previous = WebhookSignature.Sign(body, Event, Attempt, "synthetic-v2", Key, Time);
        Assert.False(AudienceWebhookV2.Verify(body, signature with { Signature = previous.Signature }, Scope, "synthetic-v2", Key, Time));
        Assert.True(WebhookSignature.Verify(body, previous, "synthetic-v2", Key, Time));
    }
}
