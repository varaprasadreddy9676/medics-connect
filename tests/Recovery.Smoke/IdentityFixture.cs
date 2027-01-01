using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

internal sealed class IdentityFixture : IAsyncDisposable
{
    internal const string Audience = "device-connect-synthetic-recovery";
    private readonly RSA tokenKey = RSA.Create(2048);
    private readonly RSA tlsKey = RSA.Create(2048);
    private readonly X509Certificate2 authority;
    private readonly X509Certificate2 server;
    private readonly WebApplication endpoint;
    private const string TokenKeyId = "synthetic-recovery-smoke-token";

    internal IdentityFixture(DirectoryInfo directory)
    {
        using var caKey = RSA.Create(2048);
        var now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest("CN=Device Connect recovery fixture CA", caKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        authority = ca.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));

        var request = new CertificateRequest("CN=localhost", tlsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new("1.3.6.1.5.5.7.3.1")
        }, true));
        using var issued = request.Create(authority, now.AddMinutes(-1), now.AddMinutes(30), [1, 5, 8]);
        server = issued.CopyWithPrivateKey(tlsKey);
        RootPath = Path.Combine(directory.FullName, "ca.pem");
        PfxPath = Path.Combine(directory.FullName, "server.pfx");
        PfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        File.WriteAllText(RootPath, authority.ExportCertificatePem());
        File.WriteAllBytes(PfxPath, server.Export(X509ContentType.Pfx, PfxPassword));

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
            options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(server)));
        endpoint = builder.Build();
        endpoint.MapGet("/fixture/.well-known/openid-configuration", () => Results.Json(new
        {
            issuer = Issuer, jwks_uri = Issuer + "/keys", id_token_signing_alg_values_supported = new[] { "RS256" }
        }));
        var parameters = tokenKey.ExportParameters(false);
        endpoint.MapGet("/fixture/keys", () => Results.Json(new
        {
            keys = new[] { new { kty = "RSA", use = "sig", kid = TokenKeyId, alg = "RS256",
                n = Base64UrlEncoder.Encode(parameters.Modulus!), e = Base64UrlEncoder.Encode(parameters.Exponent!) } }
        }));
    }

    internal string RootPath { get; }
    internal string PfxPath { get; }
    internal string PfxPassword { get; }
    internal string Issuer { get; private set; } = "";

    internal async Task StartAsync()
    {
        await endpoint.StartAsync();
        var actual = new Uri(endpoint.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!
            .Addresses.Single());
        Issuer = $"https://localhost:{actual.Port}/fixture";
    }

    internal AuthenticationHeaderValue Token(Guid subject, string client, string scopes, string audience = Audience)
    {
        var now = DateTime.UtcNow;
        var jwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer, Audience = audience, IssuedAt = now, NotBefore = now.AddMinutes(-1), Expires = now.AddMinutes(5),
            Subject = new ClaimsIdentity([new("sub", subject.ToString("D")), new("azp", client), new("scope", scopes)]),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(tokenKey) { KeyId = TokenKeyId },
                SecurityAlgorithms.RsaSha256)
        });
        return new AuthenticationHeaderValue("Bearer", jwt);
    }

    internal HttpClient Client(Uri address)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.CustomTrustStore.Add(authority);
        return new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false, AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = policy }
        }) { BaseAddress = address, Timeout = TimeSpan.FromSeconds(12) };
    }

    public async ValueTask DisposeAsync()
    {
        await endpoint.DisposeAsync();
        server.Dispose();
        authority.Dispose();
        tlsKey.Dispose();
        tokenKey.Dispose();
    }
}
