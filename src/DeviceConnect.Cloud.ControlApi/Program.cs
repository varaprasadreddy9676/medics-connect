using System.Threading.RateLimiting;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Artifacts;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
string Required(string key) => builder.Configuration[key] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing configuration: {key}");

var oidc = new Uri(Required("DC_OIDC_AUTHORITY"), UriKind.Absolute);
if (oidc.Scheme != "https" || oidc.UserInfo.Length != 0 || oidc.Query.Length != 0 || oidc.Fragment.Length != 0)
    throw new InvalidOperationException("The OIDC authority requires a fixed HTTPS issuer.");
var audience = Required("DC_OIDC_AUDIENCE");
var database = Required("DC_CONTROL_DATABASE");
var enableArtifacts = builder.Configuration.GetValue<bool>("DC_ENABLE_ARTIFACT_V2");
var enableCapture = builder.Configuration.GetValue<bool>("DC_ENABLE_CAPTURE_V2");
var enableStudio = builder.Configuration.GetValue<bool>("DC_ENABLE_STUDIO_SYNTHETIC");
var keyFlags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
using var certificate = X509CertificateLoader.LoadPkcs12FromFile(
    Required("DC_CONTROL_PFX"), Required("DC_CONTROL_PFX_PASSWORD"), keyFlags);
var host = System.Net.IPAddress.Parse(Required("DC_CONTROL_BIND_ADDRESS"));
var port = int.Parse(Required("DC_CONTROL_PORT"), System.Globalization.CultureInfo.InvariantCulture);

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 16_384;
    options.Limits.MaxRequestHeadersTotalSize = 16_384;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    options.Listen(host, port, listener => listener.UseHttps(certificate));
});
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(database));
builder.Services.AddSingleton<ReviewStore>();
if (enableStudio)
{
    builder.Services.AddSingleton(StudioFixtureConfiguration.Read(builder.Configuration));
    StudioPublicationSigner.AddConfigured(builder.Services, builder.Configuration);
}
if (enableArtifacts)
    builder.Services.AddReferenceArtifactAttachments(builder.Configuration);
if (enableCapture)
    builder.Services.AddSingleton(_ => new CaptureSigner(
        Required("DC_CAPTURE_SIGNER_CERTIFICATE"), Required("DC_CAPTURE_SIGNER_KEY")));
builder.Services.AddRequestTimeouts(options => options.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(30) });
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.Authority = oidc.AbsoluteUri.TrimEnd('/');
    options.Audience = audience;
    options.RequireHttpsMetadata = true;
    options.BackchannelHttpHandler = OidcBackchannel.Create(oidc, builder.Configuration["DC_OIDC_CA"],
        builder.Configuration["DC_OIDC_BACKCHANNEL_HOST"]);

    options.IncludeErrorDetails = false;
    options.MapInboundClaims = false;
    options.TokenValidationParameters = new()
    {
        ValidIssuer = oidc.AbsoluteUri.TrimEnd('/'),
        ValidAudience = audience,
        RequireAudience = true,
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ValidateIssuerSigningKey = true,
        RequireSignedTokens = true,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        ClockSkew = TimeSpan.FromSeconds(30)
    };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        RateLimitPartition.GetTokenBucketLimiter(http.User.FindFirst("sub")?.Value ??
            http.Connection.RemoteIpAddress?.ToString() ?? "anonymous", _ => new()
            {
                TokenLimit = 60, TokensPerPeriod = 30, ReplenishmentPeriod = TimeSpan.FromSeconds(1),
                QueueLimit = 0, AutoReplenishment = true
            }));
});

var app = builder.Build();
app.Use(async (http, next) =>
{
    http.Response.Headers.CacheControl = "no-store";
    await next(http);
});
app.UseRequestTimeouts();
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();
app.MapGet("/health/live", () => Results.NoContent());
if (enableCapture)
    _ = app.Services.GetRequiredService<CaptureSigner>();
if (enableStudio)
    _ = app.Services.GetService<StudioPublicationSigner>();
app.MapControl(builder.Configuration.GetValue<bool>("DC_ENABLE_ISSUANCE_V2"), enableArtifacts, enableCapture, enableStudio);
await app.RunAsync();
