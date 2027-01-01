using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Consumer.RelayReference;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Data.Sqlite;

if (!OperatingSystem.IsLinux() || args.Length != 2)
    return 2;

try
{
    if (args[0] is "--save" or "--save-correction" or "--probe")
        return await FixtureOperator.RunAsync(args[1], save: args[0] is "--save" or "--save-correction",
            correction: args[0] == "--save-correction");
    if (args[0] == "--assert-isolated")
        return await FixtureOperator.AssertIsolatedAsync(args[1]);
    if (args[0] != "--serve")
        return 2;

    var folder = args[1];
    var options = ReceiverOptions.Read(folder);
    using var issuer = X509CertificateLoader.LoadCertificate(PrivateFiles.Read(folder, "site-ca.cer", 8192));
    using var serving = PrivateFiles.LoadKey(folder, "server");
    using var signer = PrivateFiles.LoadKey(folder, "signer");
    if (!signer.HasPrivateKey || !serving.HasPrivateKey || options.TargetSignerSha256 != WireJson.Sha256(signer.RawData) ||
        RelayTargetProof.PublicKeySha256(signer) == RelayTargetProof.PublicKeySha256(serving))
        throw new CryptographicException("The receiving application requires an independent target signing identity.");
    var store = new ReceiverStore(options, signer);
    var builder = WebApplication.CreateBuilder([]);
    builder.Logging.ClearProviders();
    if (options.WorkspaceOrigin is not null)
        ReceiverWorkspace.AddServices(builder.Services);
    builder.Services.AddRequestTimeouts(request => request.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(10) });
    builder.WebHost.ConfigureKestrel(server =>
    {
        server.AddServerHeader = false;
        server.Limits.MaxRequestBodySize = 65_536;
        server.Limits.MaxRequestHeadersTotalSize = 8192;
        server.Limits.MaxConcurrentConnections = 16;
        server.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
        server.Listen(IPAddress.Parse(options.ListenAddress), options.Port, listen => listen.UseHttps(tls =>
        {
            tls.ServerCertificate = serving;
            tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            tls.ClientCertificateValidation = (client, chain, _) =>
                (WireJson.Sha256(client.RawData) == options.RelayCertificateSha256 ||
                 WireJson.Sha256(client.RawData) == options.OperatorCertificateSha256) &&
                FixtureOperator.VerifyChain(client, issuer, chain, "1.3.6.1.5.5.7.3.2");
        }));
    });

    var app = builder.Build();
    app.UseRequestTimeouts();
    app.Use(async (http, next) =>
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.XContentTypeOptions = "nosniff";
        try
        {
            await next();
        }
        catch (Exception error) when (error is IOException or JsonException or SqliteException or CryptographicException)
        {
            if (!http.Response.HasStarted)
                http.Response.StatusCode = 503;
        }
    });
    app.MapGet("/health/live", (HttpContext http) =>
        Peer(http, options.OperatorCertificateSha256, options.ExpiresAt) ? Results.NoContent() : Results.StatusCode(403));

    app.MapPost("/api/v2/reference-relay/transport", async (HttpContext http, CancellationToken ct) =>
    {
        if (!Peer(http, options.RelayCertificateSha256, options.ExpiresAt))
            return Results.StatusCode(403);
        if (!http.Request.HasJsonContentType() || http.Request.Headers.ContainsKey("Content-Encoding"))
            return Results.StatusCode(415);
        if (!Header(http, "X-DeviceConnect-Reference", "2.0") ||
            !Header(http, "X-DeviceConnect-Tenant", options.TenantId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Facility", options.FacilityId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Relay", options.RelayId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Route", options.RouteId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Destination", options.DestinationId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Grant-Epoch", options.GrantEpoch) ||
            !ReadId(http, "X-DeviceConnect-Event", out var eventId) || options.Slot(eventId) is not { } slot ||
            !Header(http, "X-DeviceConnect-Result", options.ResultId.ToString("D")) ||
            !Header(http, "X-DeviceConnect-Revision", slot.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)) ||
            !Header(http, "X-DeviceConnect-Representation-Sha256", slot.RepresentationSha256) ||
            !ReadId(http, "X-DeviceConnect-Handoff", out var handoff) || !ReadId(http, "X-DeviceConnect-Attempt", out var attempt))
            return Results.NotFound();

        var key = RelayTargetReceiptV2.ExpectedIdempotencyKey(options.TenantId, options.FacilityId, options.RouteId,
            options.DestinationId, eventId);
        if (!Header(http, "Idempotency-Key", key))
            return Results.NotFound();
        var bytes = new byte[65_537];
        var count = await http.Request.Body.ReadAtLeastAsync(bytes, bytes.Length, false, ct);
        if (count is < 1 or > 65_536)
            return Results.StatusCode(413);
        var accepted = store.Stage(new TransportSubmission(eventId, handoff, attempt, key), slot, bytes[..count]);
        return accepted is null ? Results.Conflict() : Results.Json(accepted, WireJson.Options, statusCode: 202);
    });

    app.MapGet("/api/v2/reference-relay/receipts/{eventId}", (HttpContext http, string eventId) =>
    {
        if (!Peer(http, options.RelayCertificateSha256, options.ExpiresAt))
            return Results.StatusCode(403);
        if (!WireJson.IsId(eventId) || options.Slot(Guid.ParseExact(eventId, "D")) is null ||
            !Header(http, "X-DeviceConnect-Reference", "2.0") ||
            !Header(http, "X-DeviceConnect-Route", options.RouteId.ToString("D")))
            return Results.NotFound();
        var receipt = store.ReadReceipt(Guid.ParseExact(eventId, "D"));
        return receipt is null ? Results.NotFound() : Results.Bytes(receipt, "application/json");
    });

    app.MapPost("/api/v2/reference-relay/fixture-save/{eventId}", (HttpContext http, string eventId) =>
    {
        if (!Peer(http, options.OperatorCertificateSha256, options.ExpiresAt))
            return Results.StatusCode(403);
        if (!WireJson.IsId(eventId) || options.Slot(Guid.ParseExact(eventId, "D")) is null ||
            !Header(http, "X-DeviceConnect-Reference", "2.0") ||
            http.Request.ContentLength != 0 || http.Request.Headers.ContainsKey("Content-Encoding"))
            return Results.NotFound();
        var receipt = store.CommitApplication(Guid.ParseExact(eventId, "D"));
        return receipt is null ? Results.Conflict() : Results.NoContent();
    });
    if (options.WorkspaceOrigin is not null)
        ReceiverWorkspace.Map(app, options, store);
    await app.RunAsync();
    return 0;
}
catch (Exception error) when (error is IOException or InvalidDataException or JsonException or ArgumentException or
    CryptographicException or UnauthorizedAccessException or HttpRequestException or OperationCanceledException or SqliteException)
{
    Console.Error.WriteLine("SYNTHETIC_RELAY_RECEIVER_FIXTURE_REFUSED");
    return 1;
}

static bool Peer(HttpContext context, string expected, DateTimeOffset expires) => DateTimeOffset.UtcNow < expires &&
    context.Connection.ClientCertificate is { } cert && WireJson.Sha256(cert.RawData) == expected;

static bool Header(HttpContext context, string name, string expected) =>
    context.Request.Headers[name] is { Count: 1 } value && value[0] == expected;

static bool ReadId(HttpContext context, string name, out Guid id)
{
    id = default;
    return context.Request.Headers[name] is { Count: 1 } value && WireJson.IsId(value[0]) && Guid.TryParse(value[0], out id);
}
