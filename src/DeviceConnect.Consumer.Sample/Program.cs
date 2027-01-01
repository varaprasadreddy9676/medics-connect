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

if (args.Length != 2 || args[0] is not ("--synthetic" or "--synthetic-workspace" or "--synthetic-capture-workspace"))
{
    Console.Error.WriteLine("Usage: DeviceConnect.Consumer.Sample --synthetic|--synthetic-workspace|--synthetic-capture-workspace <consumer-config.json>");
    return 2;
}

var captureMode = args[0] == "--synthetic-capture-workspace";
var manual = args[0] == "--synthetic-workspace" || captureMode;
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

    var workspace = config.Workspace;
    var capture = config.Capture;
    if (captureMode != (capture is not null))
        throw new InvalidDataException("The V2 receiving mode requires a separately scoped capture grant.");
    var now = TimeProvider.System.GetUtcNow();
    if (manual != (workspace is not null) || (workspace is not null &&
        (!workspace.IsValid(now) || workspace.Origin.Port == config.BindPort)))
        throw new InvalidDataException("The independent synthetic operator listener requires a valid loopback workspace grant.");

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

    CaptureWebhookScopeV2? captureScope = null;
    if (capture is not null)
    {
        if (keys.Count != 1 || !WebhookSignature.IsKeyId(capture.WebhookKeyId) ||
            !keys.TryGetValue(capture.WebhookKeyId, out var captureKey) ||
            string.IsNullOrWhiteSpace(capture.ApplicationSignerPfxPath) || !WireJson.IsDigest(capture.ApplicationSignerSha256))
            throw new InvalidDataException("The V2 receiving mode requires distinct webhook and application signer credentials.");

        captureScope = new(capture.TenantId, capture.FacilityId, capture.RouteId, capture.DestinationId,
            capture.WebhookKeyId, captureKey, Guid.Parse(workspace!.ContextId), workspace.ContextVersion,
            capture.IssuanceId, capture.Issuer, workspace.ExternalIdentifier);
        if (!captureScope.IsValid)
            throw new InvalidDataException("The direct capture webhook scope is invalid.");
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
    using var captureSigner = capture is null ? null : X509CertificateLoader.LoadPkcs12FromFile(
        ConfigPath(capture.ApplicationSignerPfxPath), Environment.GetEnvironmentVariable("DC_CAPTURE_RECEIPT_PFX_PASSWORD"), keyStorage);
    if (captureSigner is not null && (!captureSigner.HasPrivateKey || !DirectCaptureReceiptProof.IsApprovedSigner(captureSigner, now) ||
        WireJson.Sha256(captureSigner.RawData) != capture!.ApplicationSignerSha256 ||
        captureSigner.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(server.PublicKey.ExportSubjectPublicKeyInfo())))
        throw new InvalidDataException("An independently pinned application signer is required.");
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

    // Expiry closes the operator listener. An exactly bound journal can still report previously committed receipts.
    var operatorWorkspace = workspace is not null && workspace.ExpiresAt > now ? workspace : null;
    using var operatorCa = operatorWorkspace is null ? null :
        X509CertificateLoader.LoadCertificateFromFile(ConfigPath(operatorWorkspace.OperatorCaPath));
    var journal = captureMode ? null : new ConsumerJournal(databasePath, TimeProvider.System, workspace);
    var captureJournal = captureScope is null ? null : new DirectCaptureJournal(databasePath, captureScope.Audience,
        captureSigner!, TimeProvider.System);
    var builder = WebApplication.CreateBuilder();
    builder.Logging.SetMinimumLevel(LogLevel.Warning);
    builder.Services.AddSingleton(remote);
    if (journal is not null)
    {
        builder.Services.AddSingleton(journal);
        builder.Services.AddHostedService<ReceiptReporter>();
    }
    if (captureJournal is not null)
    {
        builder.Services.AddSingleton(captureJournal);
        builder.Services.AddHostedService<DirectCaptureReceiptReporter>();
    }
    if (operatorWorkspace is not null)
        DirectConsumerWorkspace.AddServices(builder.Services);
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
        if (operatorWorkspace is not null)
            options.Listen(IPAddress.Loopback, operatorWorkspace.Origin.Port, endpoint => endpoint.UseHttps(tls =>
            {
                tls.ServerCertificate = server;
                tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                tls.ClientCertificateValidation = (client, chain, _) =>
                    DirectConsumerWorkspace.ValidateOperator(operatorWorkspace, client, operatorCa!, chain, TimeProvider.System.GetUtcNow()) &&
                    (captureSigner is null || !client.PublicKey.ExportSubjectPublicKeyInfo().AsSpan()
                        .SequenceEqual(captureSigner.PublicKey.ExportSubjectPublicKeyInfo()));
            }));
    });

    var app = builder.Build();
    app.Use(async (context, next) =>
    {
        context.Response.Headers.CacheControl = "no-store";
        await next(context);
    });
    if (journal is not null)
    {
        var receiver = new WebhookReceiver(journal, remote, keys, TimeProvider.System);
        app.MapPost(DirectDelivery.EventPath, (HttpRequest request, CancellationToken ct) =>
            request.HttpContext.Connection.LocalPort == config.BindPort
                ? receiver.ReceiveAsync(request, ct) : Task.FromResult(Results.NotFound()));
        if (operatorWorkspace is not null)
            DirectConsumerWorkspace.Map(app, operatorWorkspace, journal, TimeProvider.System);
    }

    if (captureScope is not null && captureJournal is not null)
    {
        var receiver = new CaptureWebhookReceiverV2(captureScope, TimeProvider.System,
            async (item, ct) => await remote.ReadCaptureRevisionAsync(item, ct),
            (admission, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                var saved = captureJournal.Stage(admission.EventBytes, admission.Representation, Guid.Parse(admission.AttemptId));
                return Task.FromResult(saved is DirectCaptureStageDisposition.Staged or DirectCaptureStageDisposition.ExactReplay);
            });
        app.MapPost(DirectDelivery.CaptureEventPath, (HttpRequest request, CancellationToken ct) =>
            request.HttpContext.Connection.LocalPort == config.BindPort
                ? receiver.ReceiveAsync(request, ct) : Task.FromResult(Results.NotFound()));
        if (operatorWorkspace is not null)
            DirectCaptureWorkspace.Map(app,
                new DirectCaptureWorkspaceOptions(operatorWorkspace, captureScope.IssuanceId, captureScope.Issuer, captureScope.DestinationId),
                captureJournal, TimeProvider.System);
    }
    await app.RunAsync();
    return 0;
}
catch (Exception exception) when (exception is IOException or InvalidDataException or CryptographicException or JsonException or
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
    string KeycloakClientId, string KeycloakSecretPath, string DatabasePath, ConsumerKey[] Keys,
    DirectWorkspaceOptions? Workspace = null, CaptureConsumerGrant? Capture = null);

internal sealed record CaptureConsumerGrant(Guid TenantId, Guid FacilityId, Guid RouteId, Guid DestinationId,
    Guid IssuanceId, string Issuer, string WebhookKeyId, string ApplicationSignerPfxPath, string ApplicationSignerSha256);

internal sealed record ConsumerKey(string KeyId, string KeyPath);
