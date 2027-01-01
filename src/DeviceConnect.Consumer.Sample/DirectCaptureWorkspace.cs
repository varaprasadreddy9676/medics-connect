using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal sealed record DirectCaptureWorkspaceOptions(DirectWorkspaceOptions Operator, Guid IssuanceId,
    string Issuer, Guid DestinationId)
{
    internal bool IsValid(DateTimeOffset now) => Operator.IsValid(now) && Operator.ExpiresAt > now &&
        IssuanceId != Guid.Empty && Issuer is { Length: >= 1 and <= 256 } &&
        Uri.TryCreate(Issuer, UriKind.Absolute, out _) && Issuer.All(c => !char.IsControl(c)) && DestinationId != Guid.Empty;

    internal bool Matches(CanonicalCaptureV2 capture) => capture.Context is { Identifier: not null } context &&
        context.ContextId.ToString("D") == Operator.ContextId && context.IssuanceId == IssuanceId &&
        context.Revision == Operator.ContextVersion && context.Identifier.Issuer == Issuer &&
        context.Identifier.Value == Operator.ExternalIdentifier;
}

internal static class DirectCaptureWorkspace
{
    private const string Path = "/capture";
    private static string H(string? input) => HtmlEncoder.Default.Encode(input ?? "");

    internal static void Map(WebApplication app, DirectCaptureWorkspaceOptions options,
        DirectCaptureJournal journal, TimeProvider clock)
    {
        var origin = options.Operator.Origin.GetLeftPart(UriPartial.Authority);
        bool Operator(HttpContext http) => http.Request.IsHttps && http.Connection.LocalPort == options.Operator.Origin.Port &&
            string.Equals(http.Request.Host.Value, options.Operator.Origin.Authority, StringComparison.OrdinalIgnoreCase) &&
            options.IsValid(clock.GetUtcNow()) && http.Connection.ClientCertificate is { } certificate &&
            WireJson.Sha256(certificate.RawData) == options.Operator.OperatorCertificateSha256;

        app.MapGet(Path, (HttpContext http) =>
        {
            if (!Operator(http))
                return Results.StatusCode(403);
            Headers(http);
            try
            {
                var snapshot = journal.ReadWorkspace();
                var item = snapshot is null ? null : Validate(snapshot);
                if (snapshot is not null && item is null)
                {
                    app.Logger.LogWarning("DirectCaptureWorkspaceList: stored capture failed workspace validation.");
                    return Results.StatusCode(503);
                }
                return Results.Content(RenderList(options, item), "text/html; charset=utf-8");
            }
            catch (Exception error) when (error is IOException or InvalidDataException or JsonException or InvalidOperationException or SqliteException)
            {
                app.Logger.LogWarning("DirectCaptureWorkspaceList: {ErrorType}, SQLite extended code {SqliteCode}.",
                    error.GetType().Name, (error as SqliteException)?.SqliteExtendedErrorCode);
                return Results.StatusCode(503);
            }
        });

        app.MapGet(Path + "/style.css", (HttpContext http) => Operator(http)
            ? Results.Content(Styles, "text/css; charset=utf-8") : Results.StatusCode(403));

        app.MapGet(Path + "/{eventId}", (HttpContext http, string eventId, IAntiforgery csrf) =>
        {
            if (!Operator(http))
                return Results.StatusCode(403);
            if (!WireJson.IsId(eventId) || !Guid.TryParseExact(eventId, "D", out var id))
                return Results.NotFound();
            Headers(http);
            try
            {
                var snapshot = journal.ReadWorkspace(eventId);
                if (snapshot is null || snapshot.EventId != id || Validate(snapshot) is not { } item)
                    return Results.NotFound();
                var token = item.ReceiptId is null ? csrf.GetAndStoreTokens(http) : null;
                return Results.Content(RenderDetail(options, item, token), "text/html; charset=utf-8");
            }
            catch (Exception error) when (error is IOException or InvalidDataException or JsonException or InvalidOperationException or SqliteException)
            {
                return Results.StatusCode(503);
            }
        });

        app.MapPost(Path + "/{eventId}/{action}", async (HttpContext http, string eventId, string action,
            IAntiforgery csrf, CancellationToken cancellationToken) =>
        {
            if (action is not ("save" or "reject"))
                return Results.NotFound();
            if (!Operator(http) || http.Request.Headers.Origin is not { Count: 1 } source || source[0] != origin ||
                (http.Request.Headers.TryGetValue("Sec-Fetch-Site", out var site) &&
                    (site.Count != 1 || site[0] != "same-origin")))
                return Results.StatusCode(403);
            if (!WireJson.IsId(eventId) || !Guid.TryParseExact(eventId, "D", out var id) ||
                !http.Request.HasFormContentType ||
                http.Request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true ||
                http.Request.ContentLength is not (> 0 and <= 4096) || http.Request.Headers.ContainsKey("Content-Encoding"))
                return Results.BadRequest();

            try
            {
                await csrf.ValidateRequestAsync(http);
                var form = await http.Request.ReadFormAsync(cancellationToken);
                if (form.Count != 1)
                    return Results.BadRequest();
                var current = journal.ReadWorkspace(eventId);
                if (current is null || current.EventId != id || Validate(current) is null)
                    return Results.Conflict();
                if (!(action == "reject" ? journal.Reject(eventId) : journal.Save(eventId)))
                    return Results.Conflict();
                http.Response.Headers.Location = Path + "/" + id.ToString("D");
                return Results.StatusCode(StatusCodes.Status303SeeOther);
            }
            catch (AntiforgeryValidationException)
            {
                return Results.StatusCode(403);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or JsonException or InvalidOperationException or SqliteException)
            {
                return Results.StatusCode(503);
            }
        });

        DirectCaptureWorkspaceSnapshot? Validate(DirectCaptureWorkspaceSnapshot snapshot)
        {
            if (snapshot.EventId == Guid.Empty || !WireJson.IsUtc(snapshot.StagedAtUtc) ||
                !WireJson.IsId(snapshot.Result.ResultId.ToString("D")) ||
                snapshot.Result is not { Context: not null, Panel: { Observations: { Length: > 0 and <= 100 } }, Source: not null,
                    Decision: { Disposition: "TECHNICALLY_ELIGIBLE" }, RecordType: "SYNTHETIC_CAPTURE" })
                return null;
            return options.Matches(snapshot.Result) ? snapshot : null;
        }
    }

    private static void Headers(HttpContext http)
    {
        http.Response.Headers.ContentSecurityPolicy =
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        http.Response.Headers["Referrer-Policy"] = "same-origin";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
    }

    private static string ReceiptStatus(string? state) => state switch
    {
        "SENT" => "Cloud accepted the signed application receipt",
        "REPORTING" => "Reporting the signed application receipt",
        "HELD" => "Application receipt held for review",
        _ => "Application receipt pending"
    };

    private static string RenderList(DirectCaptureWorkspaceOptions options,
        DirectCaptureWorkspaceSnapshot? item)
    {
        var page = new StringBuilder($"""
            <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Direct capture workspace</title><link rel="stylesheet" href="/capture/style.css"></head>
            <body><header><p>Device Connect</p></header><main><h1>Direct capture workspace</h1>
            <p>Synthetic order <strong>{H(options.Operator.ExternalIdentifier)}</strong></p>
            """);
        if (item is null)
            page.Append("<p role=\"status\">Waiting for an approved result.</p>");
        else
            page.Append($"<article><h2><a href=\"{Path}/{item.EventId:D}\">Approved result</a></h2><p>Event <code>{H(item.EventId.ToString("D"))}</code></p><p>{(item.ReceiptId is null ? "Awaiting Save" : H(ReceiptStatus(item.ReceiptState)))}</p></article>");
        page.Append("</main></body></html>");
        return page.ToString();
    }

    private static string RenderDetail(DirectCaptureWorkspaceOptions options,
        DirectCaptureWorkspaceSnapshot item, AntiforgeryTokenSet? token)
    {
        var capture = item.Result;
        var page = new StringBuilder($"""
            <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Approved capture result</title><link rel="stylesheet" href="/capture/style.css"></head>
            <body><header><p>Device Connect</p></header><main><a href="/capture">Back to capture workspace</a>
            <h1>Approved capture result</h1><p>Synthetic order <strong>{H(options.Operator.ExternalIdentifier)}</strong></p>
            <p>Result <code>{H(capture.ResultId.ToString("D"))}</code> · revision {capture.Revision}</p>
            <p>Event <code>{H(item.EventId.ToString("D"))}</code> · staged {H(item.StagedAtUtc)}</p>
            <section><h2>Original observations</h2><table><thead><tr><th scope="col">Source field</th><th scope="col">Laterality</th>
            <th scope="col">Value</th><th scope="col">Original unit</th></tr></thead><tbody>
            """);
        foreach (var observation in capture.Panel.Observations)
            page.Append($"<tr><th scope=\"row\">{H(observation.SourceField)}</th><td>{H(observation.Laterality)}</td><td><strong>{H(observation.ValueOriginal)}</strong></td><td>{H(observation.UnitOriginal ?? "Not supplied")}</td></tr>");
        page.Append("</tbody></table>");
        if (item.ReceiptId is { } receipt)
        {
            if (item.Rejected)
                page.Append("<p>Application outcome: Rejected</p>");
            page.Append($"<p role=\"status\">{H(ReceiptStatus(item.ReceiptState))} <code>{H(receipt)}</code></p>");
        }
        else if (token is not null)
            page.Append($"""
                <form method="post" action="{Path}/{item.EventId:D}/save">
                <input type="hidden" name="{H(token.FormFieldName)}" value="{H(token.RequestToken)}">
                <button type="submit">Save result</button></form>
                <form method="post" action="{Path}/{item.EventId:D}/reject">
                <input type="hidden" name="{H(token.FormFieldName)}" value="{H(token.RequestToken)}">
                <button type="submit">Reject synthetic result</button></form>
                """);
        page.Append("</section></main></body></html>");
        return page.ToString();
    }

    private const string Styles = """
        :root { font: 100%/1.6 system-ui,sans-serif; color: #182b37; background: #f6f3ee; }
        body { margin: 0; } header { background: #172d40; color: #eef5fc; }
        header p, main { width: min(60rem, 100% - 2rem); margin-inline: auto; }
        header p { margin-block: 0; padding-block: .8rem; font-weight: 700; } main { padding-block: 2.5rem; }
        h1 { font: 500 clamp(2rem, 5vw, 3.4rem)/1.2 Georgia,serif; } article, section { margin-top: 1.5rem; padding: 1rem;
          background: white; border: 1px solid #d6dfe5; border-radius: .6rem; }
        h2 { font-size: 1.2rem; } dl { display: grid; grid-template-columns: auto 1fr; gap: .3rem 1rem; }
        code { overflow-wrap: anywhere; } table { width: 100%; border-collapse: collapse; text-align: left; }
        th, td { padding: .4rem; border-top: 1px solid #d6dfe5; overflow-wrap: anywhere; } a { color: #17496f; }
        button { border: none; border-radius: .35rem; background: #214d71; color: white; padding: .6rem 1rem; font: inherit; }
        :focus-visible { outline: 3px solid #a85728; outline-offset: 3px; }
        """;
}
