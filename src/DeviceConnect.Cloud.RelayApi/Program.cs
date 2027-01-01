using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.RateLimiting;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
string Require(string key) => builder.Configuration[key] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing relay configuration {key}.");

using var issuer = X509CertificateLoader.LoadCertificateFromFile(Require("DC_RELAY_CLIENT_CA"));
var keyStorage = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
using var certificate = X509CertificateLoader.LoadPkcs12FromFile(Require("DC_RELAY_SERVER_PFX"),
    Require("DC_RELAY_SERVER_PASSWORD"), keyStorage);
var address = IPAddress.Parse(Require("DC_RELAY_BIND_ADDRESS"));
var port = int.Parse(Require("DC_RELAY_PORT"), System.Globalization.CultureInfo.InvariantCulture);
var database = Require("DC_RELAY_DATABASE");
const string clientAuthentication = "1.3.6.1.5.5.7.3.2";

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 8192;
    options.Limits.MaxRequestHeadersTotalSize = 16_384;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(8);
    options.Listen(address, port, listener => listener.UseHttps(https =>
    {
        https.ServerCertificate = certificate;
        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        https.ClientCertificateValidation = (client, chain, _) =>
        {
            using var approved = new X509Chain();
            approved.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            approved.ChainPolicy.CustomTrustStore.Add(issuer);
            approved.ChainPolicy.ApplicationPolicy.Add(new(clientAuthentication));
            approved.ChainPolicy.DisableCertificateDownloads = true;
            // Every relay request checks the provisioned certificate and grant revocation in PostgreSQL.
            approved.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (chain is not null)
                foreach (var element in chain.ChainElements.Cast<X509ChainElement>().Skip(1))
                    approved.ChainPolicy.ExtraStore.Add(element.Certificate);
            return approved.Build(client) && client.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(usage => usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == clientAuthentication));
        };
    }));
});
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(database));
builder.Services.AddSingleton<RelayStore>();
builder.Services.AddRequestTimeouts(options => options.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(15) });
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        RateLimitPartition.GetTokenBucketLimiter(Fingerprint(http), _ => new()
        {
            TokenLimit = 25, TokensPerPeriod = 10, ReplenishmentPeriod = TimeSpan.FromSeconds(1), QueueLimit = 0,
            AutoReplenishment = true
        }));
    options.OnRejected = async (context, _) =>
    {
        context.HttpContext.Response.Headers.RetryAfter = "1";
        await RelayStore.Problem(429, "RATE_LIMITED").ExecuteAsync(context.HttpContext);
    };
});
var app = builder.Build();
app.Use(async (http, next) =>
{
    http.Response.Headers.CacheControl = "no-store";
    http.Response.Headers.XContentTypeOptions = "nosniff";
    await next();
});
app.UseRequestTimeouts();
app.UseRateLimiter();
app.MapGet("/health/live", () => Results.NoContent());

var routes = app.MapGroup("/api/v2/relay/routes/{routeId}");
routes.AddEndpointFilter(async (context, next) =>
{
    try
    {
        var http = context.HttpContext;
        var relayId = http.Request.Headers[RelayGrantExpectation.RelayIdHeader];
        var epoch = http.Request.Headers[RelayGrantExpectation.GrantEpochHeader];
        if (relayId.Count != 1 || epoch.Count != 1 || RelayGrantExpectation.Parse(relayId[0], epoch[0]) is not { } expected)
            return RelayStore.Problem(400, "RELAY_GRANT_BINDING_REQUIRED");
        http.Features.Set(expected);
        var result = await next(context);
        if (result is IFileHttpResult or IStatusCodeHttpResult { StatusCode: null or >= 200 and < 300 })
        {
            http.Response.Headers[RelayGrantExpectation.RelayIdHeader] = expected.RelayId.ToString("D");
            http.Response.Headers[RelayGrantExpectation.GrantEpochHeader] = expected.EpochText;
        }
        return result;
    }
    catch (JsonException) { return RelayStore.Problem(400, "RELAY_INVALID_HANDOFF"); }
    catch (BadHttpRequestException error) { return RelayStore.Problem(error.StatusCode, "RELAY_INVALID_REQUEST"); }
    catch (NpgsqlException) { return RelayStore.Problem(503, "STORAGE_UNAVAILABLE"); }
});
routes.MapGet("/feed", (HttpContext http, RelayStore store, string routeId, int? limit, CancellationToken ct) =>
{
    if (!WireJson.IsId(routeId))
        return Task.FromResult(RelayStore.Problem(404, "RELAY_ROUTE_UNAVAILABLE"));
    var after = http.Request.Query["after"];
    if (limit is < 1 or > 50 || http.Request.Query["limit"].Count > 1 || after.Count > 1 ||
        (after.Count == 1 && after[0] != "0" && !WireJson.IsLaneInteger(after[0])))
        return Task.FromResult(RelayStore.Problem(400, "RELAY_INVALID_CURSOR"));
    return store.FeedAsync(Fingerprint(http), http.Features.Get<RelayGrantExpectation>()!, Guid.Parse(routeId), after.Count == 0 ? 0 : RelayStore.ParseCursor(after[0]!),
        limit ?? 25, ct);
});
routes.MapGet("/binding", (HttpContext http, RelayStore store, string routeId, CancellationToken ct) =>
    WireJson.IsId(routeId)
        ? store.ReadBindingAsync(Fingerprint(http), http.Features.Get<RelayGrantExpectation>()!, Guid.Parse(routeId), ct)
        : Task.FromResult(RelayStore.Problem(404, "RELAY_ROUTE_UNAVAILABLE")));
routes.MapGet("/recovery-coverage", (HttpContext http, RelayStore store, string routeId, string? after,
    CancellationToken ct) =>
{
    if (!WireJson.IsId(routeId))
        return Task.FromResult(RelayStore.Problem(404, "RELAY_ROUTE_UNAVAILABLE"));
    if (http.Request.Query["after"].Count != 1 || after is null || (after != "0" && !WireJson.IsLaneInteger(after)))
        return Task.FromResult(RelayStore.Problem(400, "RELAY_INVALID_CURSOR"));
    return store.ReadRecoveryCoverageAsync(Fingerprint(http), http.Features.Get<RelayGrantExpectation>()!,
        Guid.Parse(routeId), RelayStore.ParseCursor(after), ct);
});
routes.MapGet("/events/{eventId}/representation", (HttpContext http, RelayStore store, string routeId, string eventId,
    CancellationToken ct) => WireJson.IsId(routeId) && WireJson.IsId(eventId)
        ? store.RepresentationAsync(Fingerprint(http), http.Features.Get<RelayGrantExpectation>()!, Guid.Parse(routeId), Guid.Parse(eventId), ct)
        : Task.FromResult(RelayStore.Problem(404, "RELAY_EVENT_UNAVAILABLE")));
routes.MapPost("/events/{eventId}/handoff", async (HttpContext http, RelayStore store, string routeId, string eventId,
    CancellationToken ct) =>
{
    if (!WireJson.IsId(routeId) || !WireJson.IsId(eventId))
        return RelayStore.Problem(404, "RELAY_EVENT_UNAVAILABLE");
    if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var type) ||
        !string.Equals(type.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
        (type.CharSet is not null && !string.Equals(type.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
        http.Request.Headers.ContainsKey("Content-Encoding"))
        return RelayStore.Problem(415, "RELAY_INVALID_MEDIA_TYPE");
    var request = await JsonSerializer.DeserializeAsync<RelayHandoffRequestV2>(http.Request.Body, WireJson.Options, ct);
    return request is { } body && body.IsValid()
        ? await store.HandoffAsync(Fingerprint(http), http.Features.Get<RelayGrantExpectation>()!, Guid.Parse(routeId), Guid.Parse(eventId), body, ct)
        : RelayStore.Problem(400, "RELAY_INVALID_HANDOFF");
});
routes.MapRelayApplicationReceipts(Fingerprint);
await app.RunAsync();

static string Fingerprint(HttpContext http) => http.Connection.ClientCertificate is { } client
    ? WireJson.Sha256(client.RawData) : "";
