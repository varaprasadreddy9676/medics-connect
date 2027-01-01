using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class OidcBackchannel
{
    internal static SocketsHttpHandler Create(Uri authority, string? rootFile, string? alternateHost)
    {
        if (alternateHost is not null && Uri.CheckHostName(alternateHost) == UriHostNameType.Unknown)
            throw new InvalidOperationException("Invalid OIDC backchannel hostname.");

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (context, ct) =>
            {
                if (context.InitialRequestMessage.RequestUri?.Scheme != "https" ||
                    !context.DnsEndPoint.Host.Equals(authority.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                    context.DnsEndPoint.Port != authority.Port)
                    throw new InvalidOperationException("Discovery host differs from the configured issuer.");

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(alternateHost ?? authority.IdnHost, authority.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        if (rootFile is not null)
        {
            using var root = X509CertificateLoader.LoadCertificateFromFile(rootFile);
            var trustedRoot = root.RawData;
            handler.SslOptions.RemoteCertificateValidationCallback = (_, presented, originalChain, errors) =>
            {
                if (presented is not X509Certificate2 leaf || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                    return false;
                using var chain = new X509Chain();
                using var pinned = X509CertificateLoader.LoadCertificate(trustedRoot);
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(pinned);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                if (originalChain is not null)
                    foreach (var intermediate in originalChain.ChainElements.Cast<X509ChainElement>().Skip(1))
                        chain.ChainPolicy.ExtraStore.Add(intermediate.Certificate);
                return chain.Build(leaf);
            };
        }
        return handler;
    }
}
