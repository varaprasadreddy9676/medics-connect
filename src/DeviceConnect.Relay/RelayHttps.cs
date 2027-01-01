using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Relay;

internal static class RelayHttps
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    internal static HttpClient Create(Uri fixedEndpoint, X509Certificate2 issuer, X509Certificate2 identity,
        IPAddress? fixedAddress = null, string? serverLeafSha256 = null)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(4),
            PooledConnectionLifetime = fixedAddress is null ? TimeSpan.FromMinutes(1) : TimeSpan.Zero,
            MaxConnectionsPerServer = 1,
            MaxResponseHeadersLength = 16,
            ConnectCallback = async (context, ct) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, fixedEndpoint.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                    context.DnsEndPoint.Port != fixedEndpoint.Port || context.InitialRequestMessage.RequestUri?.Scheme != "https")
                    throw new HttpRequestException("The relay refused an unconfigured HTTPS endpoint.");
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    if (fixedAddress is null)
                        await socket.ConnectAsync(context.DnsEndPoint, ct);
                    else
                        await socket.ConnectAsync(fixedAddress, fixedEndpoint.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [identity],
                RemoteCertificateValidationCallback = (_, presented, tlsChain, errors) =>
                {
                    if (presented is not X509Certificate2 leaf ||
                        (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None ||
                        (serverLeafSha256 is not null && WireJson.Sha256(leaf.RawData) != serverLeafSha256))
                        return false;
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(issuer);
                    chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuth));
                    chain.ChainPolicy.DisableCertificateDownloads = true;
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    if (tlsChain is not null)
                        foreach (var part in tlsChain.ChainElements.Cast<X509ChainElement>().Skip(1))
                            chain.ChainPolicy.ExtraStore.Add(part.Certificate);
                    return leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                        .Any(usage => usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuth)) && chain.Build(leaf);
                }
            }
        };
        return new HttpClient(handler)
        {
            Timeout = Timeout.InfiniteTimeSpan,
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }

    internal static async Task<byte[]> ReadJsonAsync(HttpResponseMessage response, int limit, CancellationToken ct)
    {
        var content = response.Content.Headers;
        if (!string.Equals(content.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (content.ContentType?.CharSet is { } charset && !charset.Equals("utf-8", StringComparison.OrdinalIgnoreCase)) ||
            content.ContentLength > limit || content.ContentEncoding.Count > 0)
            throw new InvalidDataException("The relay received an invalid JSON representation.");
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[limit + 1];
        var count = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, ct);
        return count is > 0 && count <= limit ? buffer[..count] : throw new InvalidDataException("The relay response is oversized or empty.");
    }

    internal static T Read<T>(byte[] bytes) where T : class => JsonSerializer.Deserialize<T>(bytes, WireJson.Options) ??
        throw new InvalidDataException("The relay response is missing.");
}
