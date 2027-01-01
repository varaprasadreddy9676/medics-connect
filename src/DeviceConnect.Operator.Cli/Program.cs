using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;

if (args is ["--help"] or ["-h"] || args.Length == 0)
{
    Console.WriteLine("""
        Device Connect operator CLI
          reviews
          inspect <review-id>
          approve <review-id> <expected-version> <context-id> <context-version> <reason>
          reject <review-id> <expected-version> <reason>
          reprocess <result-id> <expected-version> <profile-lock-sha256> <reason>
          delivery <event-id>
          retry <event-id> <destination-id> <request-id> <reason>
          enrollment-issue <tenant-id> <facility-id> <gateway-id> <new-grant-file>
          enrollment-renew <tenant-id> <facility-id> <gateway-id> <prior-cert-sha256> <new-grant-file>
          enrollment-revoke <tenant-id> <facility-id> <gateway-id> <cert-sha256>

        Configure DC_OPERATOR_ISSUER, DC_OPERATOR_CLIENT_ID, DC_OPERATOR_IDP_IP,
        DC_OPERATOR_IDP_ROOT, DC_OPERATOR_API, DC_OPERATOR_API_IP and DC_OPERATOR_API_ROOT.
        An optional DC_OPERATOR_FACILITY selects one of the user's granted facilities.
        An optional DC_OPERATOR_REQUEST_KEY fixes the idempotency key for retrying the same mutation.
        Enrollment commands use the analogous DC_ENROLLMENT_OPERATOR_* settings and a separate audience.
        """);
    return args.Length == 0 ? 2 : 0;
}

using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(16));
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    deadline.Cancel();
};

try
{
    if (args[0] is "enrollment-issue" or "enrollment-renew" or "enrollment-revoke")
        return await EnrollmentCommands.RunAsync(args, deadline.Token);

    (string Path, object? Body) action = args switch
    {
        ["reviews"] => ("/api/v1/review-items", null),
        ["inspect", var review] => ($"/api/v1/review-items/{Id(review)}", null),
        ["approve", var review, var expected, var context, var version, var reason] =>
            ($"/api/v1/review-items/{Id(review)}/approve", new
            { schemaVersion = "1.0", expectedVersion = Number(expected), contextId = Id(context), contextVersion = Number(version), reason }),
        ["reject", var review, var expected, var reason] =>
            ($"/api/v1/review-items/{Id(review)}/reject", new { schemaVersion = "1.0", expectedVersion = Number(expected), reason }),
        ["reprocess", var result, var expected, var digest, var reason] when WireJson.IsDigest(digest) =>
            ($"/api/v1/results/{Id(result)}/reprocess", new { schemaVersion = "1.0", expectedVersion = Number(expected),
                profileLockSha256 = digest, reason }),
        ["delivery", var notification] => ($"/api/v1/deliveries/{Id(notification)}", null),
        ["retry", var notification, var destination, var requestId, var reason] =>
            ($"/api/v1/deliveries/{Id(notification)}/retry", new
            { schemaVersion = "1.0", destinationId = Id(destination), requestId = Id(requestId), reason }),
        _ => throw new ArgumentException("Invalid operator command. Run with --help.")
    };

    var (path, body) = action;
    var issuer = new Uri(Required("DC_OPERATOR_ISSUER"), UriKind.Absolute);
    var issuerOrigin = new Uri(issuer.GetLeftPart(UriPartial.Authority));
    var origin = new Uri(Required("DC_OPERATOR_API"), UriKind.Absolute);
    using var idp = PinnedHttps.Create(issuerOrigin, IPAddress.Parse(Required("DC_OPERATOR_IDP_IP")),
        Required("DC_OPERATOR_IDP_ROOT"));
    using var api = PinnedHttps.Create(origin, IPAddress.Parse(Required("DC_OPERATOR_API_IP")),
        Required("DC_OPERATOR_API_ROOT"));
    var facility = Environment.GetEnvironmentVariable("DC_OPERATOR_FACILITY");
    if (facility is not null)
        path += $"?facilityId={Id(facility)}";

    using var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, path);
    request.Headers.Authorization = await new DeviceGrant(idp, issuer, Required("DC_OPERATOR_CLIENT_ID"))
        .AuthorizeAsync(deadline.Token);
    if (body is not null)
    {
        var key = Environment.GetEnvironmentVariable("DC_OPERATOR_REQUEST_KEY") ?? Guid.NewGuid().ToString();
        if (key.Length is < 1 or > 128 || key.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '.' and not '_' and not ':' and not '-'))
            throw new ArgumentException("Invalid operator idempotency key.");
        request.Headers.Add("Idempotency-Key", key);
        request.Content = JsonContent.Create(body, options: WireJson.Options);
    }

    using var response = await api.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
    await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
    var bytes = await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength, 96 * 1024, deadline.Token);
    if (!response.IsSuccessStatusCode)
    {
        using var problem = JsonDocument.Parse(bytes);
        var code = problem.RootElement.TryGetProperty("code", out var value) ? value.GetString() : "REQUEST_REFUSED";
        Console.Error.WriteLine($"Operator request returned {(int)response.StatusCode} ({code}).");
        return 1;
    }

    using var document = JsonDocument.Parse(bytes);
    Console.WriteLine(JsonSerializer.Serialize(document.RootElement, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("The operator request was cancelled or expired.");
    return 1;
}
catch (Exception exception) when (exception is ArgumentException or FormatException or InvalidOperationException or
    HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or JsonException or System.Security.Cryptography.CryptographicException)
{
    Console.Error.WriteLine("The operator request failed. Check the command, approved endpoints and authorization.");
    return 2;
}

static string Required(string key) => Environment.GetEnvironmentVariable(key) is { Length: > 0 } value
    ? value : throw new ArgumentException($"Set {key}.");
static string Id(string input) => WireJson.IsId(input) ? input : throw new ArgumentException("Invalid resource ID.");
static int Number(string input) =>
    int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number > 0
        ? number : throw new ArgumentException("Invalid version number.");
