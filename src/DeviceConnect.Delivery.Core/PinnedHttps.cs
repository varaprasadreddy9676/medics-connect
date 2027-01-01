using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DeviceConnect.Delivery.Core;

public static class PinnedHttps
{
    public static bool IsOrigin(Uri origin) => origin.IsAbsoluteUri && origin.Scheme == Uri.UriSchemeHttps &&
        origin.AbsolutePath == "/" && origin.UserInfo.Length == 0 && origin.Query.Length == 0 && origin.Fragment.Length == 0;

    public static bool IsApprovedSyntheticIp(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        var bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetwork &&
            (bytes[0] == 10 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
                (bytes[0] == 192 && bytes[1] == 168));
    }

    public static HttpClient Create(Uri origin, IPAddress address, string rootPath, string? leafSha256 = null)
    {
        if (!IsOrigin(origin) || !IsApprovedSyntheticIp(address) ||
            (IPAddress.TryParse(origin.IdnHost, out var literal) && !literal.Equals(address)))
        {
            throw new InvalidDataException("The synthetic HTTPS endpoint is outside the approved private network.");
        }

        var expectedLeaf = leafSha256 is null ? null : Convert.FromHexString(leafSha256);
        if (expectedLeaf is not null && expectedLeaf.Length != 32)
            throw new InvalidDataException("The HTTPS leaf pin must be a SHA-256 digest.");
        using var root = X509CertificateLoader.LoadCertificateFromFile(rootPath);
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            DisableCertificateDownloads = true,
            // The private route uses an exact leaf pin. The synthetic lane uses its disposable CA.
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificate(root.RawData));
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(4),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            SslOptions = new SslClientAuthenticationOptions
            {
                CertificateChainPolicy = policy,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
            ConnectCallback = async (context, cancellationToken) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, origin.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                    context.DnsEndPoint.Port != origin.Port)
                {
                    throw new HttpRequestException("The request origin is outside the configured grant.");
                }

                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(address, origin.Port), cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        if (expectedLeaf is not null)
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None && certificate is not null &&
                CryptographicOperations.FixedTimeEquals(expectedLeaf, certificate.GetCertHash(HashAlgorithmName.SHA256));
        return new HttpClient(handler) { BaseAddress = origin, Timeout = Timeout.InfiniteTimeSpan };
    }

    public static async Task<byte[]> ReadBoundedAsync(
        Stream stream, long? contentLength, int limit, CancellationToken cancellationToken)
    {
        if (contentLength > limit)
        {
            throw new InvalidDataException("HTTP payload exceeds the configured limit.");
        }

        var bytes = new byte[limit + 1];
        var count = await stream.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, cancellationToken);
        if (count > limit)
        {
            throw new InvalidDataException("HTTP payload exceeds the configured limit.");
        }

        return bytes[..count];
    }
}
