using System.Net;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Cloud.RecoveryApi;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
string Required(string key) => builder.Configuration[key] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing configuration: {key}");

var authority = new Uri(Required("DC_RECOVERY_OIDC_AUTHORITY"), UriKind.Absolute);
if (authority.Scheme != "https" || authority.UserInfo.Length != 0 || authority.Query.Length != 0 ||
    authority.Fragment.Length != 0)
    throw new InvalidOperationException("Recovery requires a fixed HTTPS identity authority.");

var audience = Required("DC_RECOVERY_OIDC_AUDIENCE");
var trustFlags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
using var certificate = X509CertificateLoader.LoadPkcs12FromFile(Required("DC_RECOVERY_PFX"),
    Required("DC_RECOVERY_PFX_PASSWORD"), trustFlags);
var address = IPAddress.Parse(Required("DC_RECOVERY_BIND_ADDRESS"));
var port = int.Parse(Required("DC_RECOVERY_PORT"), System.Globalization.CultureInfo.InvariantCulture);
const int maxImportBytes = 9 * 1024 * 1024;

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = maxImportBytes;
    options.Limits.MaxRequestHeadersTotalSize = 16_384;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    options.Listen(address, port, listener => listener.UseHttps(certificate));
});
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(Required("DC_RECOVERY_DATABASE")));
builder.Services.AddSingleton(_ => new RecoveryKeyMaterial(Required("DC_RECOVERY_RECIPIENT_KEY_ID"),
    Required("DC_RECOVERY_RECIPIENT_PRIVATE_PEM"), Required("DC_RECOVERY_QUARANTINE_KEY_ID"),
    Required("DC_RECOVERY_QUARANTINE_PUBLIC_PEM")));
builder.Services.AddSingleton<RecoveryStore>();
builder.Services.AddRequestTimeouts(options => options.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(30) });
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.Authority = authority.AbsoluteUri.TrimEnd('/');
    options.Audience = audience;
    options.RequireHttpsMetadata = true;
    options.IncludeErrorDetails = false;
    options.MapInboundClaims = false;
    options.BackchannelHttpHandler = OidcBackchannel.Create(authority, builder.Configuration["DC_RECOVERY_OIDC_CA"],
        builder.Configuration["DC_RECOVERY_OIDC_BACKCHANNEL_HOST"]);
    options.TokenValidationParameters = new()
    {
        RequireSignedTokens = true,
        ValidateIssuer = true,
        ValidateIssuerSigningKey = true,
        ValidateAudience = true,
        RequireAudience = true,
        RequireExpirationTime = true,
        ValidateLifetime = true,
        ValidIssuer = authority.AbsoluteUri.TrimEnd('/'),
        ValidAudience = audience,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        ClockSkew = TimeSpan.FromSeconds(30)
    };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.AddConcurrencyLimiter("historical-import", limiter =>
    {
        limiter.PermitLimit = 2;
        limiter.QueueLimit = 0;
    });
});

var app = builder.Build();
_ = app.Services.GetRequiredService<RecoveryKeyMaterial>();
app.Use(async (http, next) =>
{
    http.Response.Headers.CacheControl = "no-store";
    await next(http);
});
app.UseRequestTimeouts();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapRecovery();
await app.RunAsync();
