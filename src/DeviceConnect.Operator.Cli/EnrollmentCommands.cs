using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;

internal static class EnrollmentCommands
{
    internal static async Task<int> RunAsync(string[] args, CancellationToken ct)
    {
        var (enroll, revoke, output) = args switch
        {
            ["enrollment-issue", var tenant, var facility, var gateway, var file] =>
                (new IssueEnrollmentV2("2.0", tenant, facility, gateway, "ENROLL", null), (RevokeEnrollmentV2?)null, file),
            ["enrollment-renew", var tenant, var facility, var gateway, var prior, var file] =>
                (new IssueEnrollmentV2("2.0", tenant, facility, gateway, "RENEW", prior), (RevokeEnrollmentV2?)null, file),
            ["enrollment-revoke", var tenant, var facility, var gateway, var fingerprint] =>
                ((IssueEnrollmentV2?)null, new RevokeEnrollmentV2("2.0", tenant, facility, gateway, fingerprint), (string?)null),
            _ => throw new ArgumentException("Invalid enrollment command. Run with --help.")
        };
        if (enroll is not null && !enroll.IsValid() || revoke is not null && !revoke.IsValid())
            throw new ArgumentException("Invalid enrollment scope or certificate fingerprint.");

        var issuer = new Uri(Setting("ISSUER"), UriKind.Absolute);
        if (issuer.Scheme != "https" || issuer.UserInfo.Length != 0 || issuer.Query.Length != 0 || issuer.Fragment.Length != 0)
            throw new ArgumentException("An approved HTTPS enrollment issuer is required.");
        var issuerOrigin = new Uri(issuer.GetLeftPart(UriPartial.Authority));
        var origin = new Uri(Setting("API"), UriKind.Absolute);
        var outputPath = output is null ? null : CheckOutputPath(output);
        using var idp = PinnedHttps.Create(issuerOrigin, IPAddress.Parse(Setting("IDP_IP")), Setting("IDP_ROOT"));
        using var api = PinnedHttps.Create(origin, IPAddress.Parse(Setting("API_IP")), Setting("API_ROOT"));
        var scope = enroll is null ? "enrollment:revoke" : "enrollment:issue";
        var token = await new DeviceGrant(idp, issuer, Setting("CLIENT_ID")).AuthorizeAsync(ct, scope, Console.Error);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(18));

        if (enroll is null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v2/enrollment/revoke");
            request.Headers.Authorization = token;
            request.Content = JsonContent.Create(revoke, options: WireJson.Options);
            using var response = await api.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.NoContent)
                return Refused(response.StatusCode);
            Console.WriteLine("The scoped certificate revocation was accepted.");
            return 0;
        }

        // Reserve the protected output before requesting a one-use grant.
        using var grantFile = CreateGrantFile(outputPath!);
        using var issue = new HttpRequestMessage(HttpMethod.Post, "/api/v2/enrollment/grants");
        issue.Headers.Authorization = token;
        issue.Content = JsonContent.Create(enroll, options: WireJson.Options);
        using var issued = await api.SendAsync(issue, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (issued.StatusCode != HttpStatusCode.Created)
            return Refused(issued.StatusCode);
        await using var stream = await issued.Content.ReadAsStreamAsync(deadline.Token);
        var body = await PinnedHttps.ReadBoundedAsync(stream, issued.Content.Headers.ContentLength, 4096, deadline.Token);
        try
        {
            if (JsonSerializer.Deserialize<EnrollmentGrantV2>(body, WireJson.Options) is not { } grant ||
                grant.SchemaVersion != "2.0" || !WireJson.IsId(grant.GrantId) ||
                !IsGrantToken(grant.Code) || !IsGrantToken(grant.Nonce) ||
                !DateTimeOffset.TryParseExact(grant.ExpiresAtUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var expires) || expires <= DateTimeOffset.UtcNow)
                throw new InvalidDataException("The enrollment grant was invalid or expired.");
            await grantFile.WriteAsync(body, deadline.Token);
            grantFile.Flush(flushToDisk: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
        Console.WriteLine("Enrollment grant saved to the protected output file.");
        return 0;
    }

    private static bool IsGrantToken(string value)
    {
        if (!EnrollmentV2.TryToken(value, out var bytes))
            return false;
        CryptographicOperations.ZeroMemory(bytes);
        return true;
    }

    private static int Refused(HttpStatusCode status)
    {
        Console.Error.WriteLine($"Enrollment request returned HTTP {(int)status}.");
        return 1;
    }

    private static string Setting(string suffix) =>
        Environment.GetEnvironmentVariable($"DC_ENROLLMENT_OPERATOR_{suffix}") is { Length: > 0 } value
            ? value : throw new ArgumentException("Missing approved enrollment operator configuration.");

    private static string CheckOutputPath(string output)
    {
        var path = Path.GetFullPath(output);
        var directory = new DirectoryInfo(Path.GetDirectoryName(path)!);
        if (!Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase) ||
            File.Exists(path) || Directory.Exists(path) || !directory.Exists ||
            directory.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
            (OperatingSystem.IsWindows() && path.StartsWith(@"\\", StringComparison.Ordinal)))
            throw new ArgumentException("Use a new JSON output file in a regular local directory.");
        return path;
    }

    private static FileStream CreateGrantFile(string path) => OperatingSystem.IsWindows()
        ? CreateWindowsGrantFile(path)
        : new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        });

    [SupportedOSPlatform("windows")]
    private static FileStream CreateWindowsGrantFile(string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var owner = identity.User ?? throw new UnauthorizedAccessException("The output file needs an authenticated owner.");
        var security = new FileSecurity();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl, AccessControlType.Allow));
        return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None,
            4096, FileOptions.None, security);
    }
}
