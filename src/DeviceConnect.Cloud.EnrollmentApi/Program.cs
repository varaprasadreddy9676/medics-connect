using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Cloud.EnrollmentApi;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
string Required(string key) => builder.Configuration[key] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing configuration: {key}");

var authority = new Uri(Required("DC_ENROLLMENT_OIDC_AUTHORITY"), UriKind.Absolute);
if (authority.Scheme != "https" || authority.UserInfo.Length != 0 || authority.Query.Length != 0 || authority.Fragment.Length != 0)
    throw new InvalidOperationException("Enrollment requires a fixed HTTPS identity authority.");
var audience = Required("DC_ENROLLMENT_OIDC_AUDIENCE");
var trustFlags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
using var serverCertificate = X509CertificateLoader.LoadPkcs12FromFile(Required("DC_ENROLLMENT_TLS_PFX"),
    Required("DC_ENROLLMENT_TLS_PASSWORD"), trustFlags);
using var issuerCertificate = X509CertificateLoader.LoadPkcs12FromFile(Required("DC_ENROLLMENT_ISSUER_PFX"),
    Required("DC_ENROLLMENT_ISSUER_PASSWORD"), trustFlags);
if (serverCertificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(
        issuerCertificate.PublicKey.ExportSubjectPublicKeyInfo()))
    throw new InvalidOperationException("HTTPS and enrollment signing require distinct keys and certificates.");

using var legacyClientRoot = builder.Configuration["DC_ENROLLMENT_LEGACY_CLIENT_CA"] is { Length: > 0 } rootFile
    ? X509CertificateLoader.LoadCertificateFromFile(rootFile) : null;

builder.WebHost.ConfigureKestrel(server =>
{
    server.AddServerHeader = false;
    server.Limits.MaxRequestBodySize = 8192;
    server.Limits.MaxRequestHeadersTotalSize = 16_384;
    server.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(8);
    var address = IPAddress.Parse(Required("DC_ENROLLMENT_BIND_ADDRESS"));
    var port = int.Parse(Required("DC_ENROLLMENT_PORT"), System.Globalization.CultureInfo.InvariantCulture);
    server.Listen(address, port, listener => listener.UseHttps(options =>
    {
        options.ServerCertificate = serverCertificate;
        options.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
        options.ClientCertificateValidation = (certificate, _, _) =>
            EnrollmentIssuer.ValidatePrior(certificate, issuerCertificate, legacyClientRoot);
    }));
});
builder.Services.AddSingleton(new EnrollmentIssuer(issuerCertificate));
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(Required("DC_ENROLLMENT_DATABASE")));
builder.Services.AddSingleton<EnrollmentStore>();
builder.Services.AddRequestTimeouts(timeout => timeout.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(12) });
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.AddFixedWindowLimiter("enrollment", limit =>
    {
        limit.PermitLimit = 90;
        limit.Window = TimeSpan.FromMinutes(1);
        limit.QueueLimit = 0;
    });
});
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.Authority = authority.AbsoluteUri.TrimEnd('/');
    options.Audience = audience;
    options.RequireHttpsMetadata = true;
    options.IncludeErrorDetails = false;
    options.MapInboundClaims = false;
    options.BackchannelHttpHandler = OidcBackchannel.Create(authority, builder.Configuration["DC_ENROLLMENT_OIDC_CA"],
        builder.Configuration["DC_ENROLLMENT_OIDC_BACKCHANNEL_HOST"]);
    options.TokenValidationParameters = new()
    {
        RequireSignedTokens = true, RequireExpirationTime = true, RequireAudience = true,
        ValidateIssuer = true, ValidateIssuerSigningKey = true, ValidateAudience = true, ValidateLifetime = true,
        ValidIssuer = authority.AbsoluteUri.TrimEnd('/'), ValidAudience = audience,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ClockSkew = TimeSpan.FromSeconds(15)
    };
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.Use(async (http, next) =>
{
    http.Response.Headers.CacheControl = "no-store";
    if (!http.Request.IsHttps)
    {
        http.Response.StatusCode = 400;
        return;
    }
    await next(http);
});
app.UseRequestTimeouts();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health/live", () => Results.NoContent());
app.MapGet("/health/ready", async (EnrollmentStore store, CancellationToken ct) =>
{
    try
    {
        return await store.IsReadyAsync(ct) ? Results.NoContent() : Results.StatusCode(503);
    }
    catch (NpgsqlException)
    {
        return Results.StatusCode(503);
    }
}).RequireRateLimiting("enrollment");

var enrollment = app.MapGroup("/api/v2/enrollment").RequireRateLimiting("enrollment");
enrollment.AddEndpointFilter(async (context, next) =>
{
    if (!context.HttpContext.Request.HasJsonContentType())
        return Failure(415, "JSON_REQUIRED");
    try { return await next(context); }
    catch (BadHttpRequestException error) when (error.StatusCode == 413) { return Failure(413, "REQUEST_TOO_LARGE"); }
    catch (JsonException) { return Failure(400, "INVALID_REQUEST"); }
    catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
    { return Failure(409, "ENROLLMENT_CONFLICT"); }
    catch (Exception error) when (error is NpgsqlException or System.Security.Cryptography.CryptographicException or InvalidDataException)
    { return Failure(503, "ENROLLMENT_UNAVAILABLE"); }
});
enrollment.MapPost("/grants", async (HttpContext http, EnrollmentStore store, CancellationToken ct) =>
{
    if (Actor(http, "enrollment:issue") is not { } actor)
        return Failure(403, "ENROLLMENT_FORBIDDEN");
    var body = await JsonSerializer.DeserializeAsync<IssueEnrollmentV2>(http.Request.Body, WireJson.Options, ct);
    if (body is null || !body.IsValid())
        return Failure(400, "INVALID_REQUEST");
    var grant = await store.IssueAsync(actor, body, ct);
    return grant is null ? Failure(403, "ENROLLMENT_FORBIDDEN") : Results.Json(grant, WireJson.Options, statusCode: 201);
}).RequireAuthorization();

enrollment.MapPost("/redeem", async (HttpContext http, EnrollmentStore store, CancellationToken ct) =>
{
    var body = await JsonSerializer.DeserializeAsync<RedeemEnrollmentV2>(http.Request.Body, WireJson.Options, ct);
    if (body is null)
        return Failure(400, "INVALID_REQUEST");
    var presented = await http.Connection.GetClientCertificateAsync(ct);
    return Redemption(await store.RedeemAsync(body, presented, ct));
});
enrollment.MapPost("/redeem-scoped", async (HttpContext http, EnrollmentStore store, CancellationToken ct) =>
{
    var body = await JsonSerializer.DeserializeAsync<RedeemScopedEnrollmentV2>(http.Request.Body, WireJson.Options, ct);
    if (body?.ExpectedScope is not { } scope || !scope.IsValid())
        return Failure(400, "INVALID_REQUEST");
    var presented = await http.Connection.GetClientCertificateAsync(ct);
    return Redemption(await store.RedeemScopedAsync(body, presented, ct));
});

enrollment.MapPost("/revoke", async (HttpContext http, EnrollmentStore store, CancellationToken ct) =>
{
    if (Actor(http, "enrollment:revoke") is not { } actor)
        return Failure(403, "ENROLLMENT_FORBIDDEN");
    var body = await JsonSerializer.DeserializeAsync<RevokeEnrollmentV2>(http.Request.Body, WireJson.Options, ct);
    if (body is null || !body.IsValid())
        return Failure(400, "INVALID_REQUEST");
    return await store.RevokeAsync(actor, body, ct) ? Results.NoContent() : Failure(403, "ENROLLMENT_FORBIDDEN");
}).RequireAuthorization();

await app.RunAsync();

static IResult Failure(int status, string code) => Results.Json(new { code }, WireJson.Options, statusCode: status);

static IResult Redemption(RedeemOutcome outcome) => outcome.Certificate is { } certificate
    ? Results.Json(certificate, WireJson.Options)
    : outcome.Conflict ? Failure(409, "ENROLLMENT_CONFLICT") : Failure(403, "ENROLLMENT_REFUSED");

static EnrollmentActor? Actor(HttpContext http, string scope)
{
    var subjects = http.User.FindAll("sub").Select(claim => claim.Value).ToArray();
    var issuers = http.User.FindAll("iss").Select(claim => claim.Value).ToArray();
    var scopes = http.User.FindAll("scope").SelectMany(claim => claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    return http.User.Identity?.IsAuthenticated == true && subjects is [ { Length: > 0 and <= 256 } subject ] &&
        issuers is [ { Length: >= 9 and <= 256 } issuer ] && scopes.Contains(scope, StringComparer.Ordinal)
        ? new EnrollmentActor(issuer, subject) : null;
}
