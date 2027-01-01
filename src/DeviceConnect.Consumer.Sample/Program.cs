using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Consumer.Sample;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Data.Sqlite;

if (args.Length != 2 || args[0] != "--synthetic")
{
    Console.Error.WriteLine("Usage: DeviceConnect.Consumer.Sample --synthetic <consumer-config.json>");
    return 2;
}

var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
try
{
    var path = Path.GetFullPath(args[1]);
    var directory = Path.GetDirectoryName(path)!;
    await using var file = File.OpenRead(path);
    var rawConfig = await PinnedHttps.ReadBoundedAsync(file, file.Length, 16384, CancellationToken.None);
    var config = JsonSerializer.Deserialize<ConsumerConfig>(rawConfig, WireJson.Options);
    if (config is null || !IPAddress.TryParse(config.BindIp, out var bind) || !PinnedHttps.IsApprovedSyntheticIp(bind) ||
        config.BindPort is < 1 or > 65_535 || !IPAddress.TryParse(config.CloudApprovedIp, out var cloudIp) ||
        !IPAddress.TryParse(config.KeycloakApprovedIp, out var keycloakIp) || config.CloudOrigin is null || config.KeycloakTokenEndpoint is null ||
        !ClientCredentials.IsKeycloakEndpoint(config.KeycloakTokenEndpoint) ||
        !WebhookSignature.IsKeyId(config.KeycloakClientId) || config.Keys is not { Length: > 0 and <= 3 })
    {
        throw new InvalidDataException("Synthetic consumer configuration is invalid.");
    }

    string ConfigPath(string candidate) => Path.GetFullPath(candidate, directory);
    var keyDigests = new HashSet<string>(StringComparer.Ordinal);
    foreach (var entry in config.Keys)
    {
        if (entry is null || !WebhookSignature.IsKeyId(entry.KeyId) || keys.ContainsKey(entry.KeyId))
        {
            throw new InvalidDataException("Synthetic consumer signing key identifiers are invalid.");
        }

        var key = ProtectedSecret.Read(ConfigPath(entry.KeyPath), 128);
        if (key.Length < 32 || !keyDigests.Add(WireJson.Sha256(key)))
        {
            CryptographicOperations.ZeroMemory(key);
            throw new InvalidDataException("Synthetic consumer signing keys must be independent.");
        }

        keys.Add(entry.KeyId, key);
    }

    var secretBytes = ProtectedSecret.Read(ConfigPath(config.KeycloakSecretPath), 2048);
    string keycloakSecret;
    try
    {
        keycloakSecret = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
            .GetString(secretBytes).TrimEnd('\n', '\r');
        if (keycloakSecret.Length == 0 || keycloakSecret.Any(char.IsControl))
        {
            throw new InvalidDataException("Synthetic consumer secret is invalid.");
        }
    }
    finally
    {
        CryptographicOperations.ZeroMemory(secretBytes);
    }

    var keyStorage = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
    var certPassword = Environment.GetEnvironmentVariable("DC_CONSUMER_PFX_PASSWORD");
    using var server = X509CertificateLoader.LoadPkcs12FromFile(ConfigPath(config.ServerPfxPath), certPassword, keyStorage);
    var oauthOrigin = new Uri(config.KeycloakTokenEndpoint.GetLeftPart(UriPartial.Authority) + "/");
    using var identity = PinnedHttps.Create(oauthOrigin, keycloakIp, ConfigPath(config.KeycloakRootPath));
    using var cloud = PinnedHttps.Create(config.CloudOrigin, cloudIp, ConfigPath(config.CloudRootPath));
    using var oauth = new ClientCredentials(identity, config.KeycloakTokenEndpoint, config.KeycloakClientId,
        keycloakSecret, TimeProvider.System);
    var remote = new CloudConsumerClient(cloud, oauth, TimeProvider.System);

    var databasePath = ConfigPath(config.DatabasePath);
    if (!OperatingSystem.IsWindows())
    {
        var dataDirectory = Path.GetDirectoryName(databasePath)!;
        var privateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Directory.CreateDirectory(dataDirectory, privateDirectory);
        if ((File.GetUnixFileMode(dataDirectory) & ~privateDirectory) != 0)
        {
            throw new UnauthorizedAccessException("The synthetic application store directory must be private.");
        }
    }

    var journal = new ConsumerJournal(databasePath, TimeProvider.System);
    var receiver = new WebhookReceiver(journal, remote, keys, TimeProvider.System);
    var builder = WebApplication.CreateBuilder();
    builder.Logging.SetMinimumLevel(LogLevel.Warning);
    builder.Services.AddSingleton(journal);
    builder.Services.AddSingleton(remote);
    builder.Services.AddHostedService<ReceiptReporter>();
    builder.WebHost.ConfigureKestrel(options =>
    {
        options.AddServerHeader = false;
        options.Limits.MaxRequestBodySize = DirectDelivery.MaxEventBytes;
        options.Limits.MaxRequestHeadersTotalSize = 8192;
        options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
        options.Listen(bind, config.BindPort, endpoint => endpoint.UseHttps(tls =>
        {
            tls.ServerCertificate = server;
            tls.ClientCertificateMode = ClientCertificateMode.NoCertificate;
        }));
    });

    var app = builder.Build();
    app.Use(async (context, next) =>
    {
        context.Response.Headers.CacheControl = "no-store";
        await next(context);
    });
    app.MapPost(DirectDelivery.EventPath, receiver.ReceiveAsync);
    await app.RunAsync();
    return 0;
}
catch (Exception exception) when (exception is IOException or CryptographicException or JsonException or
    UnauthorizedAccessException or ArgumentException or SqliteException)
{
    Console.Error.WriteLine("SYNTHETIC_CONSUMER_CONFIGURATION_OR_STORAGE_UNAVAILABLE");
    return 1;
}
finally
{
    foreach (var key in keys.Values)
    {
        CryptographicOperations.ZeroMemory(key);
    }
}

internal sealed record ConsumerConfig(
    string BindIp, int BindPort, string ServerPfxPath, Uri CloudOrigin, string CloudApprovedIp,
    string CloudRootPath, Uri KeycloakTokenEndpoint, string KeycloakApprovedIp, string KeycloakRootPath,
    string KeycloakClientId, string KeycloakSecretPath, string DatabasePath, ConsumerKey[] Keys);

internal sealed record ConsumerKey(string KeyId, string KeyPath);
