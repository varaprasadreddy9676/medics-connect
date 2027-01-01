using System.Net.Security;
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
string Required(string name) => builder.Configuration[name] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing catalog configuration {name}.");

var issuer = new Uri(Required("DC_OIDC_AUTHORITY"), UriKind.Absolute);
if (issuer.Scheme != "https" || issuer.UserInfo.Length > 0 || issuer.Query.Length > 0 || issuer.Fragment.Length > 0)
    throw new InvalidOperationException("The catalog requires a fixed HTTPS issuer.");

var audience = Required("DC_OIDC_AUDIENCE");
var database = Required("DC_CATALOG_DATABASE");
var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
using var certificate = X509CertificateLoader.LoadPkcs12FromFile(
    Required("DC_CATALOG_PFX"), Required("DC_CATALOG_PFX_PASSWORD"), flags);
var address = System.Net.IPAddress.Parse(Required("DC_CATALOG_BIND_ADDRESS"));
var port = int.Parse(Required("DC_CATALOG_PORT"), System.Globalization.CultureInfo.InvariantCulture);
var size = CatalogValidation.ArchiveLimit + 65_536;
var gatewayRootPath = builder.Configuration["DC_CATALOG_GATEWAY_CA"];
using var gatewayRoot = gatewayRootPath is null ? null : X509CertificateLoader.LoadCertificateFromFile(gatewayRootPath);

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = size;
    options.Limits.MaxRequestHeadersTotalSize = 16_384;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    options.Listen(address, port, listener => listener.UseHttps(https =>
    {
        https.ServerCertificate = certificate;
        if (gatewayRoot is null)
            return;

        const string ClientAuth = "1.3.6.1.5.5.7.3.2";
        https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
        https.ClientCertificateValidation = (presented, provided, errors) =>
        {
            if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
                return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(gatewayRoot);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuth));
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (provided is not null)
                foreach (var element in provided.ChainElements.Cast<X509ChainElement>().Skip(1))
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            return chain.Build(presented) && presented.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ClientAuth));
        };
    }));
});
builder.Services.Configure<FormOptions>(options =>
{
    options.BufferBody = false;
    options.ValueCountLimit = 3;
    options.ValueLengthLimit = 8192;
    options.MultipartBodyLengthLimit = size;
    options.MultipartHeadersCountLimit = 8;
    options.MultipartHeadersLengthLimit = 4096;
});
builder.Services.AddSingleton(_ => new NpgsqlDataSourceBuilder(database).Build());
builder.Services.AddSingleton<CatalogStore>();
builder.Services.AddRequestTimeouts(options => options.DefaultPolicy = new() { Timeout = TimeSpan.FromSeconds(45) });
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.Authority = issuer.AbsoluteUri.TrimEnd('/');
    options.Audience = audience;
    options.RequireHttpsMetadata = true;
    options.BackchannelHttpHandler = OidcBackchannel.Create(issuer, builder.Configuration["DC_OIDC_CA"],
        builder.Configuration["DC_OIDC_BACKCHANNEL_HOST"]);
    options.IncludeErrorDetails = false;
    options.MapInboundClaims = false;
    options.TokenValidationParameters = new()
    {
        ValidIssuer = issuer.AbsoluteUri.TrimEnd('/'), ValidAudience = audience,
        ValidateIssuer = true, ValidateAudience = true, RequireAudience = true,
        ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true,
        ValidateIssuerSigningKey = true, ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        ClockSkew = TimeSpan.FromSeconds(30)
    };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    var perPrincipal = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        RateLimitPartition.GetTokenBucketLimiter(http.User.FindFirst("sub")?.Value ?? "anonymous", _ => new()
        {
            TokenLimit = 40, TokensPerPeriod = 20, ReplenishmentPeriod = TimeSpan.FromSeconds(1), QueueLimit = 0,
            AutoReplenishment = true
        }));
    var payloads = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        (http.Request.Method == "POST" && http.Request.Path == "/api/v3/catalog/packages") ||
            (http.Request.Method == "GET" && http.Request.Path.Value?.EndsWith("/archive", StringComparison.Ordinal) == true)
            ? RateLimitPartition.GetConcurrencyLimiter("archives", _ => new() { PermitLimit = 2, QueueLimit = 0 })
            : RateLimitPartition.GetNoLimiter("lightweight"));
    options.GlobalLimiter = PartitionedRateLimiter.CreateChained(perPrincipal, payloads);
});
var app = builder.Build();
app.Use(async (http, next) =>
{
    http.Response.Headers.CacheControl = "no-store";
    http.Response.Headers.XContentTypeOptions = "nosniff";
    await next(http);
});
app.UseRequestTimeouts();
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();
app.MapGet("/health/live", () => Results.NoContent());
app.MapCatalog(gatewayRoot is not null);
await app.RunAsync();
