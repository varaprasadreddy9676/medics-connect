using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Consumer.RelayReference;

internal sealed record OperatorSettings(string SchemaVersion, bool SyntheticOnly, Guid EventId, string Address, string ServerSha256,
    Guid? CorrectionEventId = null);

internal static class FixtureOperator
{
    private const string ReceiverHost = "relay-fixture-receiver";
    private const int ReceiverPort = 8467;
    private const string ServerUsage = "1.3.6.1.5.5.7.3.1";

    internal static async Task<int> RunAsync(string folder, bool save)
        => await RunAsync(folder, save, correction: false);

    internal static async Task<int> RunAsync(string folder, bool save, bool correction)
    {
        var options = JsonSerializer.Deserialize<OperatorSettings>(PrivateFiles.Read(folder, "operator.json", 8192), WireJson.Options);
        if (options is not { SchemaVersion: "2.0", SyntheticOnly: true } || options.EventId == Guid.Empty ||
            (options.CorrectionEventId is { } correctionId && (correctionId == Guid.Empty || correctionId == options.EventId)) ||
            (correction && options.CorrectionEventId is null) ||
            !PrivateFiles.IsSyntheticAddress(options.Address) || !WireJson.IsDigest(options.ServerSha256))
            return 2;
        var target = IPAddress.Parse(options.Address);
        using var issuer = X509CertificateLoader.LoadCertificate(PrivateFiles.Read(folder, "site-ca.cer", 8192));
        using var client = PrivateFiles.LoadKey(folder, "operator");
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(3),
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [client],
                RemoteCertificateValidationCallback = (_, certificate, provided, errors) =>
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
                    certificate is X509Certificate2 leaf && options.ServerSha256 == WireJson.Sha256(leaf.RawData) &&
                    VerifyChain(leaf, issuer, provided, ServerUsage),
            },
            ConnectCallback = async (context, ct) =>
            {
                if (context.DnsEndPoint.Host != ReceiverHost || context.DnsEndPoint.Port != ReceiverPort)
                    throw new HttpRequestException("The fixture operator origin is fixed.");
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(target, ReceiverPort, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
        var eventId = correction ? options.CorrectionEventId!.Value : options.EventId;
        var path = save ? $"/api/v2/reference-relay/fixture-save/{eventId:D}" : "/health/live";
        using var request = new HttpRequestMessage(save ? HttpMethod.Post : HttpMethod.Get, $"https://{ReceiverHost}:{ReceiverPort}{path}");
        if (save)
            request.Content = new ByteArrayContent([]);
        request.Headers.Add("X-DeviceConnect-Reference", "2.0");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        return response.StatusCode == HttpStatusCode.NoContent ? 0 : 1;
    }

    internal static async Task<int> AssertIsolatedAsync(string approvedSyntheticAddress)
    {
        if (approvedSyntheticAddress != "172.29.246.10")
            return 2;
        using var cap = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using var probe = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await probe.ConnectAsync(IPAddress.Parse(approvedSyntheticAddress), ReceiverPort, cap.Token);
            Console.Error.WriteLine("RELAY_PRIVATE_TARGET_NETWORK_REACHABLE");
            return 1;
        }
        catch (Exception error) when (error is SocketException or OperationCanceledException)
        {
            Console.WriteLine("RELAY_PRIVATE_TARGET_NETWORK_UNREACHABLE");
            return 0;
        }
    }

    internal static bool VerifyChain(X509Certificate2 client, X509Certificate2 root, X509Chain? presented, string purpose)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(purpose));
        if (presented is not null)
            foreach (var part in presented.ChainElements.Cast<X509ChainElement>().Skip(1))
                chain.ChainPolicy.ExtraStore.Add(part.Certificate);
        return client.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(usage => usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == purpose)) && chain.Build(client);
    }
}
