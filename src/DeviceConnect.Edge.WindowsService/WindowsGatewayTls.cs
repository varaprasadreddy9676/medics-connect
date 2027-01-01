using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Edge.Core;

namespace DeviceConnect.Edge.WindowsService;

internal static class WindowsGatewayTls
{
    internal static HttpClientHandler CreateHandler(Assignment assignment, X509Certificate2 credential, bool useProxy)
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = useProxy && !assignment.HasPinnedSiteCloud,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            CheckCertificateRevocationList = true,
        };
        handler.ClientCertificates.Add(credential);
        if (assignment.HasPinnedSiteCloud && assignment.CloudTlsServerSha256 is { } digest)
        {
            var hash = Convert.FromHexString(digest);
            handler.ServerCertificateCustomValidationCallback = (request, certificate, _, errors) =>
                request.RequestUri is { IsAbsoluteUri: true } target &&
                target.GetLeftPart(UriPartial.Authority) == assignment.CloudOrigin.GetLeftPart(UriPartial.Authority) &&
                MatchesPinnedLeaf(certificate, errors, hash);
        }
        return handler;
    }

    internal static bool MatchesPinnedLeaf(X509Certificate2? leaf, SslPolicyErrors errors, ReadOnlySpan<byte> expectedHash) =>
        errors == SslPolicyErrors.None && leaf is not null &&
        CryptographicOperations.FixedTimeEquals(leaf.GetCertHash(HashAlgorithmName.SHA256), expectedHash);
}
