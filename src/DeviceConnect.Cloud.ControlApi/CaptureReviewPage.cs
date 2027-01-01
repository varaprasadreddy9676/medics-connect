using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> CaptureReviewPageAsync(NpgsqlTransaction tx, Principal principal,
        Guid cursor, int limit, CancellationToken ct)
    {
        var items = await Rows(tx, """
            SELECT j.raw_id,j.state,j.outcome_code,o.disposition,o.reason_code
            FROM dc.capture_parse_job j
            LEFT JOIN LATERAL (
                SELECT disposition,reason_code
                FROM dc.capture_technical_outcome o
                WHERE o.tenant_id=j.tenant_id AND o.facility_id=j.facility_id AND o.raw_id=j.raw_id
                ORDER BY o.ordinal DESC LIMIT 1
            ) o ON true
            WHERE j.tenant_id=@tenant AND j.facility_id=@facility AND j.raw_id>@after
            ORDER BY j.raw_id LIMIT @take
            """, r => new
        {
            rawId = r.GetGuid(0),
            parseState = r.GetString(1),
            parseCode = Text(r, 2),
            disposition = Text(r, 3),
            reasonCode = Text(r, 4)
        }, ct, Scope(principal, ("after", cursor), ("take", limit + 1)));
        return Reply.Body(200, new
        {
            schemaVersion = "2.0",
            items = items.Take(limit),
            nextCursor = items.Count > limit ? items[limit - 1].rawId.ToString("D") : null
        });
    }
}
