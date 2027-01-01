using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed class ReviewFixture(string adminDsn)
{
    private const string Issuer = "https://keycloak.invalid/realms/synthetic-test";
    internal Site SiteA { get; } = Site.Create("a");
    internal Site SiteB { get; } = Site.Create("b");

    internal string RuntimeConnectionString =>
        new NpgsqlConnectionStringBuilder(adminDsn) { Username = "dc_test_control" }.ConnectionString;

    internal async Task InitializeAsync(bool issuance = false)
    {
        if (new NpgsqlConnectionStringBuilder(adminDsn).Username != "dc_test_admin")
            throw new InvalidOperationException("Use the disposable test cluster created by the test shell script.");
        await ExecuteAsync("""
            CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
            CREATE ROLE dc_test_control LOGIN NOBYPASSRLS;
            GRANT dc_control TO dc_test_control;
            """);
        var migrations = new List<string> { "001_ingress.sql", "002_parse.sql", "003_review.sql", "004_dispatch.sql" };
        if (issuance)
            migrations.Add("005_issuance.sql");
        foreach (var name in migrations)
        {
            var path = Path.Combine(AppContext.BaseDirectory, name);
            await ExecuteAsync(await File.ReadAllTextAsync(path));
        }
        await SeedAsync(SiteA);
        await SeedAsync(SiteB);
        if (issuance)
            await ExecuteAsync("""
                INSERT INTO dc.context_issuer_grant (tenant_id, facility_id, actor_id, issuer)
                SELECT tenant_id, facility_id, actor_id, 'urn:dc:demo:order'
                FROM dc.control_principal WHERE actor_kind = 'CONTEXT_CLIENT'
                """);
    }

    private async Task SeedAsync(Site site)
    {
        var fixture = JsonSerializer.Deserialize<RawEnvelope>(
            await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "raw-envelope.v1.json")), WireJson.Options)!;
        var envelope = fixture with { RawId = site.Raw.ToString(), GatewayId = site.Gateway.ToString(),
            AssignmentId = site.Assignment.ToString(), DeviceId = site.Device.ToString() };

        await ExecuteAsync("""
            INSERT INTO dc.facility VALUES (@tenant, @facility);
            INSERT INTO dc.gateway_identity VALUES (@tenant, @facility, @gateway, @cert, NULL);
            INSERT INTO dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id,
                device_id, profile_lock, active, expected_sequence)
            VALUES (@tenant, @facility, @assignment, 1, @gateway, @device, @lock, TRUE, 2);
            INSERT INTO dc.profile_lock (tenant_id, facility_id, profile_lock, plugin_id, package_version,
                manifest_sha256, parser_package_sha256, mapping_version, context_issuer)
            VALUES (@tenant, @facility, @lock, 'dc.parser.sim-line', '1.0.0', @manifest, @package, '1.0.0', 'urn:dc:demo:order');
            INSERT INTO dc.raw_record (tenant_id, facility_id, raw_id, assignment_id, generation, sequence,
                gateway_id, device_id, profile_lock, envelope, payload)
            VALUES (@tenant, @facility, @raw, @assignment, 1, 1, @gateway, @device, @lock, CAST(@envelope AS jsonb), @payload);
            INSERT INTO dc.receipt (tenant_id, facility_id, raw_id, receipt_id)
            VALUES (@tenant, @facility, @raw, gen_random_uuid());
            INSERT INTO dc.parse_attempt (tenant_id, facility_id, raw_id, attempt_id, attempt_number, profile_lock,
                manifest_sha256, parser_package_sha256, status, reason, started_at)
            VALUES (@tenant, @facility, @raw, @attempt, 1, @lock, @manifest, @package,
                'PARSED', 'AWAITING_REVIEW', clock_timestamp());
            INSERT INTO dc.parse_candidate (tenant_id, facility_id, raw_id, attempt_id, context_issuer,
                context_identifier, source_message_id, source_status, right_value, left_value, output_sha256)
            VALUES (@tenant, @facility, @raw, @attempt, 'urn:dc:demo:order', 'TEST-ORDER-1001',
                'SIM-0001', 'not-supplied', '15.0', '16.00', @output);
            INSERT INTO dc.parse_job (tenant_id, facility_id, raw_id, state, attempt_count,
                outcome_code, candidate_attempt_id)
            VALUES (@tenant, @facility, @raw, 'DONE', 1, 'AWAITING_REVIEW', @attempt);
            INSERT INTO dc.destination VALUES (@tenant, @facility, @destination, TRUE, TRUE, 'https://127.0.0.1:9446/', 'test');
            INSERT INTO dc.control_principal (issuer, subject, tenant_id, facility_id, actor_id, actor_kind,
                allowed_scopes, destination_id)
            VALUES
                (@issuer, @human, @tenant, @facility, gen_random_uuid(), 'HUMAN', ARRAY['technical:approve','technical:review','ops:read'], NULL),
                (@issuer, @context, @tenant, @facility, gen_random_uuid(), 'CONTEXT_CLIENT', ARRAY['context:write'], NULL),
                (@issuer, @consumer, @tenant, @facility, gen_random_uuid(), 'DESTINATION_CLIENT',
                    ARRAY['results:read','receipts:write'], @destination)
            """, ("tenant", site.Tenant), ("facility", site.Facility), ("gateway", site.Gateway), ("raw", site.Raw),
            ("assignment", site.Assignment), ("device", site.Device), ("destination", site.Destination),
            ("cert", WireJson.Sha256(site.Gateway.ToByteArray())), ("manifest", new string('a', 64)),
            ("package", new string('b', 64)), ("output", new string('c', 64)), ("lock", envelope.ProfileLockSha256),
            ("attempt", Guid.NewGuid()), ("envelope", JsonSerializer.Serialize(envelope, WireJson.Options)),
            ("payload", envelope.DecodePayload()), ("issuer", Issuer), ("human", site.HumanActor.Subject),
            ("context", site.ContextActor.Subject), ("consumer", site.DestinationActor.Subject));
    }

    internal Task InjectApprovalFailureAsync() => ExecuteAsync("""
        CREATE FUNCTION dc.test_fail_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test delivery failure'; END $$;
        CREATE TRIGGER test_fail_delivery BEFORE INSERT ON dc.delivery
            FOR EACH ROW EXECUTE FUNCTION dc.test_fail_delivery()
        """);

    internal Task ClearApprovalFailureAsync() =>
        ExecuteAsync("DROP TRIGGER test_fail_delivery ON dc.delivery; DROP FUNCTION dc.test_fail_delivery()");

    internal async Task<TokenActor> AddOtherDestinationActorAsync(Site owner)
    {
        var subject = "different-destination";
        await ExecuteAsync("""
            INSERT INTO dc.destination VALUES (@tenant,@facility,@destination,FALSE,TRUE,'https://127.0.0.1:9447/','test');
            INSERT INTO dc.control_principal (issuer,subject,tenant_id,facility_id,actor_id,actor_kind,allowed_scopes,destination_id)
            VALUES (@issuer,@subject,@tenant,@facility,gen_random_uuid(),'DESTINATION_CLIENT',ARRAY['receipts:write'],@destination)
            """, ("tenant", owner.Tenant), ("facility", owner.Facility), ("destination", Guid.NewGuid()),
            ("issuer", Issuer), ("subject", subject));
        return owner.DestinationActor with { Subject = subject, Scopes = ["receipts:write"] };
    }

    internal async Task AssertRejectedAsync(Guid eventId)
    {
        await using var connection = new NpgsqlConnection(adminDsn);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("""
            SELECT (SELECT count(*) FROM dc.consumer_receipt WHERE event_id=@event)=1
                AND EXISTS (SELECT FROM dc.consumer_receipt WHERE event_id=@event AND outcome='APPLICATION_REJECTED'
                    AND external_commit_ref IS NULL)
                AND EXISTS (SELECT FROM dc.delivery WHERE event_id=@event AND state='APPLICATION_REJECTED'
                    AND NOT ambiguous_attempt AND lease_token IS NULL AND lease_expires_at IS NULL)
            """, connection);
        command.Parameters.AddWithValue("event", eventId);
        if (await command.ExecuteScalarAsync() is not true)
            throw new InvalidOperationException("Exact application rejection was not retained as the terminal delivery outcome.");
    }

    internal async Task AssertDecisionCountAsync(int expected)
    {
        await using var connection = new NpgsqlConnection(adminDsn);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("""
            SELECT (SELECT count(*) FROM dc.technical_decision) AS decisions,
                   (SELECT count(*) FROM dc.result_revision) AS revisions,
                   (SELECT count(*) FROM dc.outbox) AS events, (SELECT count(*) FROM dc.delivery) AS deliveries,
                   (SELECT count(*) FROM dc.audit WHERE code='TECHNICALLY_APPROVED') AS approval_audits
            """, connection);
        await using var row = await command.ExecuteReaderAsync();
        if (!await row.ReadAsync() || Enumerable.Range(0, 5).Any(index => row.GetInt64(index) != expected))
            throw new InvalidOperationException("Technical decision, revision, event and delivery are inconsistent.");
    }

    internal async Task AssertAmbiguousAsync(Guid eventId, bool expected)
    {
        await using var connection = new NpgsqlConnection(adminDsn);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("SELECT ambiguous_attempt FROM dc.delivery WHERE event_id = @event", connection);
        command.Parameters.AddWithValue("event", eventId);
        if ((bool?)await command.ExecuteScalarAsync() != expected)
            throw new InvalidOperationException("Delivery ambiguity does not match the recorded application evidence.");
    }

    private async Task ExecuteAsync(string sql, params (string Name, object Value)[] parameters)
    {
        await using var connection = new NpgsqlConnection(adminDsn);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        await command.ExecuteNonQueryAsync();
    }

    internal static TokenActor Actor(string subject, params string[] scopes) => new(Issuer, subject, scopes, null);
}

internal sealed record Site(Guid Tenant, Guid Facility, Guid Raw, Guid Gateway, Guid Assignment, Guid Device,
    Guid Destination, TokenActor HumanActor, TokenActor ContextActor, TokenActor DestinationActor)
{
    internal static Site Create(string prefix) => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), ReviewFixture.Actor($"{prefix}-human", "technical:approve", "technical:review"),
        ReviewFixture.Actor($"{prefix}-context", "context:write"),
        ReviewFixture.Actor($"{prefix}-destination", "results:read", "receipts:write", "technical:approve"));
}
