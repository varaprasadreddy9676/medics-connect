using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal static class DirectConsumerWorkspace
{
    private const string Path = "/workspace";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    private static string H(string? input) => HtmlEncoder.Default.Encode(input ?? "");

    internal static void AddServices(IServiceCollection services) => services.AddAntiforgery(options =>
    {
        options.Cookie.Name = "__Host-dc-direct-csrf";
        options.Cookie.Path = "/";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.HttpOnly = true;
    });

    internal static bool ValidateOperator(DirectWorkspaceOptions options, X509Certificate2 client, X509Certificate2 root,
        X509Chain? presented, DateTimeOffset now)
    {
        if (options.ExpiresAt <= now || WireJson.Sha256(client.RawData) != options.OperatorCertificateSha256 ||
            !client.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(usage => usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ClientAuthentication)))
            return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthentication));
        if (presented is not null)
            foreach (var part in presented.ChainElements.Cast<X509ChainElement>().Skip(1))
                chain.ChainPolicy.ExtraStore.Add(part.Certificate);
        return chain.Build(client);
    }

    internal static void Map(WebApplication app, DirectWorkspaceOptions options, ConsumerJournal journal, TimeProvider clock)
    {
        var origin = options.Origin.GetLeftPart(UriPartial.Authority);
        bool Operator(HttpContext http) => http.Request.IsHttps && http.Connection.LocalPort == options.Origin.Port &&
            string.Equals(http.Request.Host.Value, options.Origin.Authority, StringComparison.OrdinalIgnoreCase) &&
            clock.GetUtcNow() < options.ExpiresAt && http.Connection.ClientCertificate is { } certificate &&
            WireJson.Sha256(certificate.RawData) == options.OperatorCertificateSha256;

        app.MapGet(Path, (HttpContext http, IAntiforgery csrf) =>
        {
            if (!Operator(http))
                return Results.StatusCode(403);
            http.Response.Headers.ContentSecurityPolicy =
                "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
            http.Response.Headers["Referrer-Policy"] = "same-origin";
            http.Response.Headers["X-Content-Type-Options"] = "nosniff";
            try
            {
                var snapshot = journal.ReadWorkspace();
                var token = snapshot is { ReceiptId: null } ? csrf.GetAndStoreTokens(http) : null;
                return Results.Content(Render(options, snapshot, token), "text/html; charset=utf-8");
            }
            catch (Exception error) when (error is SqliteException or IOException or InvalidDataException or System.Text.Json.JsonException)
            {
                return Results.StatusCode(503);
            }
        });

        app.MapGet(Path + "/style.css", (HttpContext http) => Operator(http)
            ? Results.Content(Styles, "text/css; charset=utf-8") : Results.StatusCode(403));

        app.MapPost(Path + "/save", async (HttpContext http, IAntiforgery csrf, CancellationToken ct) =>
        {
            if (!Operator(http) || http.Request.Headers.Origin is not { Count: 1 } source || source[0] != origin ||
                (http.Request.Headers.TryGetValue("Sec-Fetch-Site", out var site) && (site.Count != 1 || site[0] != "same-origin")))
                return Results.StatusCode(403);
            if (http.Request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true ||
                !http.Request.HasFormContentType || http.Request.ContentLength is not (> 0 and <= 4096) ||
                http.Request.Headers.ContainsKey("Content-Encoding"))
                return Results.BadRequest();

            try
            {
                await csrf.ValidateRequestAsync(http);
                var form = await http.Request.ReadFormAsync(ct);
                if (form["eventId"] is not { Count: 1 } eventId || !WireJson.IsId(eventId[0]) || !journal.SaveWorkspace(eventId[0]!))
                    return Results.Conflict();
                http.Response.Headers.Location = Path;
                return Results.StatusCode(303);
            }
            catch (AntiforgeryValidationException)
            {
                return Results.StatusCode(403);
            }
            catch (Exception error) when (error is SqliteException or IOException or InvalidDataException or System.Text.Json.JsonException)
            {
                return Results.StatusCode(503);
            }
        });
    }

    private static string Render(DirectWorkspaceOptions options, DirectWorkspaceSnapshot? item, AntiforgeryTokenSet? token)
    {
        var receipt = item?.ReceiptState switch
        {
            "SENT" => "Cloud accepted the application receipt",
            "HELD" => "Application receipt held for review",
            "REPORTING" => "Reporting application receipt",
            _ => "Application receipt pending"
        };
        var page = new StringBuilder($"""
            <!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Direct receiving workspace</title><link rel="stylesheet" href="/workspace/style.css"></head>
            <body><header><p>Device Connect</p></header><main>
            <h1>Direct receiving workspace</h1><p>Synthetic order <strong>{H(options.ExternalIdentifier)}</strong></p>
            <section aria-label="Delivery evidence"><h2>Delivery evidence</h2><dl>
            <dt>Transport</dt><dd>{(item is null ? "Waiting for verified webhook" : "Original result staged")}</dd>
            <dt>Application</dt><dd>{(item?.ReceiptId is null ? "Awaiting Save" : "Result committed")}</dd>
            """);
        if (item?.ReceiptId is { } receiptId)
            page.Append($"<dt>Receipt</dt><dd>{H(receipt)} <code>{H(receiptId)}</code></dd>");
        page.Append("</dl></section>");
        if (item is not null)
        {
            page.Append($"""
                <section aria-label="Incoming result"><h2>Incoming result</h2>
                <p>Result <code>{H(item.Result.ResultId)}</code> · revision {item.Result.Revision}</p>
                <p>Event <code>{H(item.EventId)}</code> · staged {H(item.StagedAtUtc)}</p>
                <table><caption>Original observations</caption><thead><tr><th scope="col">Source field</th>
                <th scope="col">Laterality</th><th scope="col">Value</th><th scope="col">Original unit</th></tr></thead><tbody>
                """);
            foreach (var observation in item.Result.Observations)
                page.Append($"<tr><th scope=\"row\">{H(observation.SourceField)}</th><td>{H(observation.Laterality)}</td><td><strong>{H(observation.ValueOriginal)}</strong></td><td>{H(observation.UnitOriginal ?? "Unavailable")}</td></tr>");
            page.Append("</tbody></table>");
            if (token is not null)
                page.Append($"""
                    <form method="post" action="/workspace/save">
                    <input type="hidden" name="{H(token.FormFieldName)}" value="{H(token.RequestToken)}">
                    <input type="hidden" name="eventId" value="{H(item.EventId)}">
                    <button type="submit">Save result</button></form>
                    """);
            page.Append("</section>");
        }
        page.Append("<p><a href=\"/workspace\">Refresh delivery evidence</a></p></main></body></html>");
        return page.ToString();
    }

    private const string Styles = """
        :root { font: 100%/1.6 system-ui,sans-serif; color: #182b37; background: #f6f3ee; }
        body { margin: 0; } header { background: #172d40; color: #eef5fc; }
        header p, main { width: min(60rem, 100% - 2rem); margin-inline: auto; }
        header p { margin-block: 0; padding-block: .8rem; font-weight: 700; }
        main { padding-block: 2.5rem; }
        h1 { font: 500 clamp(2rem, 5vw, 3.4rem)/1.2 Georgia,serif; margin-bottom: .3rem; }
        section { margin-top: 1.5rem; padding: 1rem; background: white; border: 1px solid #d6dfe5; border-radius: .6rem; }
        h2 { font-size: 1.2rem; margin: 0 0 .65rem; }
        dl { display: grid; grid-template-columns: auto 1fr; gap: .3rem 1rem; }
        dd { margin: 0; } dt { font-weight: 650; } code { overflow-wrap: anywhere; }
        table { width: 100%; border-collapse: collapse; text-align: left; }
        th, td { padding: .4rem; border-top: 1px solid #d6dfe5; }
        caption { text-align: left; font-weight: 650; }
        form { margin-top: 1.2rem; } a { color: #17496f; }
        button { border: none; border-radius: .35rem; background: #214d71; color: white; padding: .6rem 1rem; font: inherit; }
        :focus-visible { outline: 3px solid #a85728; outline-offset: 3px; }
        """;
}
