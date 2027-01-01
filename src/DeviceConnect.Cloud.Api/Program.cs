using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using DeviceConnect.Artifacts;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

string Required(string key) =>
    config[key] is { Length: > 0 } value ? value : throw new InvalidOperationException($"Missing configuration: {key}");

var database = Required("DC_INGRESS_DATABASE");
var enableArtifacts = config.GetValue<bool>("DC_ENABLE_ARTIFACT_V2");
var enableCaptureArtifactLink = config.GetValue<bool>("DC_ENABLE_CAPTURE_ARTIFACT_LINK_V2");
if (enableCaptureArtifactLink && !enableArtifacts)
    throw new InvalidOperationException("DC_ENABLE_CAPTURE_ARTIFACT_LINK_V2 requires DC_ENABLE_ARTIFACT_V2.");
var enableOwnership = config.GetValue<bool>("DC_ENABLE_OWNERSHIP_V2");
var enableCapture = config.GetValue<bool>("DC_ENABLE_CAPTURE_V2");
var issuer = X509CertificateLoader.LoadCertificateFromFile(Required("DC_CLIENT_CA"));
var keyStorage = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
var server = X509CertificateLoader.LoadPkcs12FromFile(
    Required("DC_SERVER_PFX"), Required("DC_SERVER_PFX_PASSWORD"), keyStorage);
var address = IPAddress.Parse(Required("DC_INGRESS_BIND_ADDRESS"));
var port = int.Parse(Required("DC_INGRESS_PORT"), System.Globalization.CultureInfo.InvariantCulture);

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = WireJson.MaxEnvelopeBytes;
    options.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    options.Listen(address, port, listener => listener.UseHttps(https =>
    {
        https.ServerCertificate = server;
        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        https.ClientCertificateValidation = (certificate, presentedChain, errors) =>
        {
            if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
                return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(issuer);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            if (presentedChain is not null)
            {
                foreach (var element in presentedChain.ChainElements.Cast<X509ChainElement>().Skip(1))
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
            // The gateway binding checks database revocation in every request transaction.
            return chain.Build(certificate) &&
                   certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                       .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"));
        };
    }));
});

builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(database));
builder.Services.AddSingleton<IngressStore>();
if (enableArtifacts)
    builder.Services.AddReferenceArtifactIngress(config);
if (enableCaptureArtifactLink)
    builder.Services.AddSingleton<CaptureArtifactLinkIngress>();
builder.Services.AddRequestTimeouts(options => options.DefaultPolicy = new()
{
    Timeout = TimeSpan.FromSeconds(30)
});
if (enableOwnership)
    builder.Services.AddSingleton(_ => new FreshnessSigner(
        Required("DC_OWNERSHIP_SIGNER_CERTIFICATE"), Required("DC_OWNERSHIP_SIGNER_KEY")));
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetTokenBucketLimiter(IngressRoutes.Fingerprint(context), _ => new()
        {
            TokenLimit = 60,
            TokensPerPeriod = 30,
            ReplenishmentPeriod = TimeSpan.FromSeconds(1),
            AutoReplenishment = true,
            QueueLimit = 0
        }));
    options.OnRejected = async (context, ct) =>
    {
        context.HttpContext.Response.Headers.RetryAfter = "1";
        await IngressRoutes.Problem(context.HttpContext, 429, "RATE_LIMITED").ExecuteAsync(context.HttpContext);
    };
});

var app = builder.Build();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    await next(context);
});
app.UseRequestTimeouts();
app.UseRateLimiter();
app.MapGet("/health/live", () => Results.NoContent());
app.MapIngress();
if (enableArtifacts)
    app.MapArtifactIngressV2(IngressRoutes.Fingerprint, enableCaptureArtifactLink);
if (enableOwnership)
{
    _ = app.Services.GetRequiredService<FreshnessSigner>();
    app.MapOwnershipFreshness();
}
if (enableCapture)
    app.MapCaptureEdge();
try
{
    await app.RunAsync();
}
finally
{
    server.Dispose();
    issuer.Dispose();
}
