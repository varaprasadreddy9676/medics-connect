using System.Text;
using System.Text.Encodings.Web;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Antiforgery;

namespace DeviceConnect.Consumer.RelayReference;

internal static class ReceiverWorkspace
{
    private const string Path = "/workspace";
    private static string H(string? value) => HtmlEncoder.Default.Encode(value ?? "");

    internal static void AddServices(IServiceCollection services) => services.AddAntiforgery(options =>
    {
        options.Cookie.Name = "__Host-dc-receiver-csrf";
        options.Cookie.Path = "/";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.HttpOnly = true;
    });

    internal static void Map(WebApplication app, ReceiverOptions options, ReceiverStore store)
    {
        var authority = options.WorkspaceOrigin!.Authority;
        var origin = options.WorkspaceOrigin.GetLeftPart(UriPartial.Authority);
        bool Operator(HttpContext http) => http.Request.IsHttps &&
            string.Equals(authority, http.Request.Host.Value, StringComparison.OrdinalIgnoreCase) &&
            DateTimeOffset.UtcNow < options.ExpiresAt && http.Connection.ClientCertificate is { } certificate &&
            WireJson.Sha256(certificate.RawData) == options.OperatorCertificateSha256;

        app.MapGet(Path, (HttpContext http, IAntiforgery antiforgery) =>
        {
            if (!Operator(http))
                return Results.StatusCode(403);
            var requested = http.Request.Query["eventId"];
            if (requested.Count > 1 || (requested.Count == 1 &&
                (!WireJson.IsId(requested[0]) || options.Slot(Guid.ParseExact(requested[0]!, "D")) is null)))
                return Results.NotFound();
            var eventId = requested.Count == 1 ? Guid.ParseExact(requested[0]!, "D") : options.EventId;
            http.Response.Headers.ContentSecurityPolicy =
                "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
            http.Response.Headers["Referrer-Policy"] = "same-origin";
            http.Response.Headers["X-Frame-Options"] = "DENY";
            var observed = store.ReadWorkspace(eventId);
            var token = observed is { Representation: not null, ReceiptId: null } ? antiforgery.GetAndStoreTokens(http) : null;
            return Results.Content(Render(options, observed, token), "text/html; charset=utf-8");
        });

        app.MapGet(Path + "/style.css", (HttpContext http) => Operator(http)
            ? Results.Content(Styles, "text/css; charset=utf-8") : Results.StatusCode(403));

        app.MapPost(Path + "/save", async (HttpContext http, IAntiforgery antiforgery) =>
        {
            if (!Operator(http) || http.Request.Headers.Origin is not { Count: 1 } source || source[0] != origin ||
                (http.Request.Headers.TryGetValue("Sec-Fetch-Site", out var site) && (site.Count != 1 || site[0] != "same-origin")))
                return Results.StatusCode(403);
            if (!http.Request.HasFormContentType || http.Request.ContentType?.StartsWith("application/x-www-form-urlencoded",
                StringComparison.OrdinalIgnoreCase) != true || http.Request.ContentLength is not (> 0 and <= 4096) ||
                http.Request.Headers.ContainsKey("Content-Encoding"))
                return Results.BadRequest();
            try
            {
                await antiforgery.ValidateRequestAsync(http);
            }
            catch (AntiforgeryValidationException)
            {
                return Results.StatusCode(403);
            }

            var eventId = options.EventId;
            if (options.Correction is not null)
            {
                var form = await http.Request.ReadFormAsync();
                var requested = form["eventId"];
                if (requested.Count != 1 || !WireJson.IsId(requested[0]) ||
                    options.Slot(Guid.ParseExact(requested[0]!, "D")) is null)
                    return Results.BadRequest();
                eventId = Guid.ParseExact(requested[0]!, "D");
            }
            if (store.CommitApplication(eventId) is null)
                return Results.Conflict();
            http.Response.Headers.Location = options.Correction is null ? Path : $"{Path}?eventId={eventId:D}";
            return Results.StatusCode(StatusCodes.Status303SeeOther);
        });
    }

    private static string Render(ReceiverOptions options, ReceiverWorkspaceSnapshot observed, AntiforgeryTokenSet? token)
    {
        var committed = observed.ReceiptId is not null;
        var correctionMode = options.Correction is not null;
        var corrected = observed.Revision == 2;
        var status = committed ? "Application committed" : observed.Representation is null ? "Waiting for transport" : "Staged for review";
        var intro = committed
            ? corrected ? "The receiving application committed this corrected revision and recorded its signed receipt."
                : "The receiving application committed this exact result and recorded its signed receipt."
            : observed.Representation is null
                ? corrected ? "The relay has not staged the configured corrected revision."
                    : "The relay has not staged the configured result."
                : corrected ? "The relay staged the exact corrected revision. Save commits this revision and records its signed receipt."
                    : "The relay staged the original bytes. Save commits the result in this receiving application and records its signed receipt.";
        var page = new StringBuilder($"""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Relay receiving workspace</title><link rel="stylesheet" href="/workspace/style.css"></head>
            <body><header class="masthead"><div class="frame"><p class="product">Device Connect</p><p>Synthetic reference receiver</p></div></header>
            <main class="frame"><div class="overview"><div><h1>Relay receiving workspace</h1><p>{H(intro)}</p></div>
            <a class="refresh" href="/workspace">Refresh</a></div>
            <section aria-labelledby="result-heading" class="card"><div class="result-head"><h2 id="result-heading">Incoming result</h2>
            <strong class="state{(committed ? " committed" : "")}" role="status">{H(status)}</strong></div>
            """);
        if (correctionMode)
            page.Append($"""
                <nav class="revisions" aria-label="Result revision">
                <a href="{Path}?eventId={options.EventId:D}"{(corrected ? "" : " aria-current=\"page\"")}>Original revision 1</a>
                <a href="{Path}?eventId={options.Correction!.EventId:D}"{(corrected ? " aria-current=\"page\"" : "")}>Corrected revision 2</a>
                </nav>
                """);
        if (observed.Representation is { } result)
        {
            page.Append("""
                <table><caption>
                """);
            page.Append(correctionMode ? corrected ? "Corrected revision observations" : "Original revision observations" : "Original observations");
            page.Append("""
                </caption><thead><tr><th scope="col">Source field</th><th scope="col">Laterality</th>
                <th scope="col">Value</th><th scope="col">Original unit</th></tr></thead><tbody>
                """);
            foreach (var observation in result.Panel.Observations)
                page.Append($"<tr><th scope=\"row\">{H(observation.SourceField)}</th><td>{H(observation.Laterality)}</td><td class=\"value\">{H(observation.ValueOriginal)}</td><td>{H(observation.UnitOriginal ?? "Not supplied")}</td></tr>");
            page.Append("</tbody></table>");
        }

        if (observed.ReceiptId is { } receipt)
            page.Append($"<div class=\"action\"><span>Signed receipt ID</span><code>{H(receipt)}</code></div>");
        else if (token is not null)
            page.Append($"""
                <form class="action" method="post" action="/workspace/save">
                <input type="hidden" name="{H(token.FormFieldName)}" value="{H(token.RequestToken)}">
                {(correctionMode ? $"<input type=\"hidden\" name=\"eventId\" value=\"{observed.EventId:D}\">" : "")}
                <button type="submit">{(corrected ? "Save corrected revision" : "Save result")}</button></form>
                """);

        page.Append($"""
            </section>
            <details class="scope"><summary>Delivery identifiers</summary><dl>
            <dt>Tenant</dt><dd>{options.TenantId:D}</dd><dt>Facility</dt><dd>{options.FacilityId:D}</dd>
            <dt>Relay</dt><dd>{options.RelayId:D}</dd><dt>Grant epoch</dt><dd>{H(options.GrantEpoch)}</dd>
            <dt>Route</dt><dd>{options.RouteId:D}</dd><dt>Destination</dt><dd>{options.DestinationId:D}</dd>
            <dt>Event</dt><dd>{observed.EventId:D}</dd><dt>Result revision</dt><dd>{options.ResultId:D} / {observed.Revision}</dd>
            <dt>Representation SHA-256</dt><dd>{H(corrected ? options.Correction!.RepresentationSha256 : options.RepresentationSha256)}</dd>
            </dl></details></main></body></html>
            """);
        return page.ToString();
    }

    private const string Styles = """
        :root { color-scheme: light; font: 100%/1.55 system-ui, sans-serif; background: #f6f3ee; color: #182b37; }
        * { box-sizing: border-box; } body { margin: 0; }
        .frame { width: min(67rem, 100% - 3rem); margin-inline: auto; }
        .masthead { background: #172d40; color: #eef5fc; }
        .masthead .frame { display: flex; gap: .5rem 2rem; justify-content: space-between; align-items: center; flex-wrap: wrap; padding-block: .85rem; }
        .masthead p { margin: 0; } .product { font-weight: 750; }
        main { padding-block: clamp(2rem, 6vw, 5rem); }
        .overview, .result-head { display: flex; align-items: start; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
        h1, h2 { line-height: 1.2; margin: 0; } h1 { font: 500 clamp(2rem, 5vw, 3.55rem)/1.13 Georgia, serif; }
        h2 { font-size: 1.25rem; } .overview p { max-width: 53ch; margin: .8rem 0 0; }
        .card { background: white; margin-top: 2rem; border-radius: .75rem; border: 1px solid #d6dfe5; box-shadow: 0 .5rem 2rem #172d400b; }
        .result-head, .action { padding: 1.25rem clamp(.9rem, 4vw, 1.75rem); }
        .state { font-size: .85rem; color: #624316; background: #f9ecd0; border-radius: 2rem; padding: .2rem .75rem; }
        .state.committed { color: #155046; background: #dcefe9; }
        .action { display: flex; gap: .45rem 1rem; flex-wrap: wrap; align-items: center; border-top: 1px solid #d6dfe5; }
        .action code { overflow-wrap: anywhere; } .revisions { display: flex; gap: .75rem; padding: 1rem clamp(.9rem, 4vw, 1.75rem) 0; }
        .revisions a { color: #17496f; padding: .42rem .65rem; border-radius: .35rem; } .revisions a[aria-current] { font-weight: 700; background: #edf2f7; }
        table { width: 100%; border-collapse: collapse; text-align: left; } caption { text-align: left; font-weight: 650; padding: .7rem .9rem; }
        td, th { border-top: 1px solid #d6dfe5; padding: .65rem clamp(.25rem, 1.6vw, 1rem); overflow-wrap: anywhere; }
        thead { background: #edf2f7; font-size: .9rem; } .value { font-family: ui-monospace, monospace; font-weight: 650; }
        .refresh { color: #17496f; padding: .42rem .65rem; } button { padding: .68rem 1.15rem; border-radius: .4rem; border: 0;
          background: #214d71; color: white; cursor: pointer; font: inherit; font-weight: 650; } button:hover { background: #153951; }
        :focus-visible { outline: 3px solid #a85728; outline-offset: 3px; } .scope { margin-top: 1rem; padding: 1rem;
          border: 1px solid #d6dfe5; border-radius: .65rem; } summary { cursor: pointer; font-weight: 650; }
        dl { display: grid; grid-template-columns: auto 1fr; gap: .35rem 1rem; } dt { font-weight: 650; } dd { margin: 0; overflow-wrap: anywhere; }
        @media (max-width: 38rem) { .frame { width: calc(100% - 1.5rem); } dl { grid-template-columns: 1fr; } }
        """;
}
