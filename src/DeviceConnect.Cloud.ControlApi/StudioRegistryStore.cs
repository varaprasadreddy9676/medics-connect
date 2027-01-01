using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Studio;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> CreateStudioVersionAsync(NpgsqlTransaction tx, Principal p,
        ReferenceStudioRequest request, string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "studio_create_version", key, request, async () =>
        {
            var reference = await LockedStudioReferenceAsync(tx, p, request.ReferenceProfileLockSha256, ct);
            if (reference is null)
                return Reply.Error(404, "STUDIO_REFERENCE_UNAVAILABLE");

            var fixtures = request.Fixtures.OrderBy(fixture => fixture?.FixtureId, StringComparer.Ordinal).ToArray();
            var preview = ReferenceStudio.Preview(request.Draft, reference, fixtures);
            if (preview is not { State: "DRAFT_ONLY", DeterministicLockBase64: { } lockBase64, DraftSha256: { } lockHash })
                return Reply.Error(422, preview.ReasonCode);
            if (fixtures.Any(fixture => !SafeStudioFixture(fixture)))
                return Reply.Error(422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");

            var draft = Convert.FromBase64String(lockBase64);
            var fixtureBytes = JsonSerializer.SerializeToUtf8Bytes(fixtures, WireJson.Options);
            var previewBytes = JsonSerializer.SerializeToUtf8Bytes(preview, WireJson.Options);
            var proof = new StudioProofIdentity(lockHash, WireJson.Sha256(fixtureBytes), WireJson.Sha256(previewBytes));
            var version = Guid.NewGuid();
            await Execute(tx, """
                INSERT INTO dc.studio_profile_version (tenant_id,facility_id,version_id,profile_id,reference_profile_lock,
                    draft_lock,draft_sha256,fixture_set,fixture_sha256,preview,preview_sha256,authored_by)
                VALUES (@tenant,@facility,@version,@profile,@reference,@draft,@draft_hash,@fixtures,@fixture_hash,
                    @preview,@preview_hash,@actor)
                """, ct, Scope(p, ("version", version), ("profile", request.Draft.ProfileId),
                ("reference", request.ReferenceProfileLockSha256), ("draft", draft), ("draft_hash", proof.DraftSha256),
                ("fixtures", fixtureBytes), ("fixture_hash", proof.FixtureSetSha256), ("preview", previewBytes),
                ("preview_hash", proof.PreviewSha256), ("actor", p.Actor)));
            await AuditAsync(tx, p, version, "STUDIO_DRAFT_CREATED", ct);
            return Reply.Body(201, new { schemaVersion = "1.0", versionId = version, state = "DRAFT", proof, preview });
        }, ct);

    internal static Task<Reply> ReviewStudioVersionAsync(NpgsqlTransaction tx, Principal p, Guid version,
        StudioReviewRequest request, string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "studio_review_version", key, new { version, request }, async () =>
        {
            await LockStudioVersionAsync(tx, p, version, ct);
            var draft = await ReadStudioVersionAsync(tx, p, version, ct);
            if (draft is null)
                return Reply.Error(404, "STUDIO_VERSION_UNAVAILABLE");
            if (p.Actor == draft.Author)
                return Reply.Error(403, "STUDIO_SELF_REVIEW_FORBIDDEN");
            if (draft.Proof != request.Proof || await ReadStudioReviewAsync(tx, p, version, ct) is not null)
                return Reply.Error(409, "STUDIO_REVIEW_CONFLICT");
            var supported = await ReplayStudioProofAsync(tx, p, draft, ct);
            if (supported is null || (request.Approve && supported.ReasonCode != "FIXTURES_MATCH"))
                return Reply.Error(409, "STUDIO_APPROVED_FIXTURE_PROOF_REQUIRED");

            var review = Guid.NewGuid();
            await Execute(tx, """
                INSERT INTO dc.studio_profile_review (tenant_id,facility_id,version_id,review_id,authored_by,reviewed_by,
                    approved,reason_code)
                VALUES (@tenant,@facility,@version,@review,@author,@actor,@approved,@reason)
                """, ct, Scope(p, ("version", version), ("review", review), ("author", draft.Author), ("actor", p.Actor),
                ("approved", request.Approve), ("reason", request.ReasonCode)));
            var state = request.Approve ? "APPROVED" : "REJECTED";
            await AuditAsync(tx, p, version, "STUDIO_DRAFT_" + state, ct);
            return Reply.Body(201, new { schemaVersion = "1.0", versionId = version, reviewId = review, state, proof = draft.Proof });
        }, ct);

    internal static Task<Reply> PublishStudioVersionAsync(NpgsqlTransaction tx, Principal p, Guid version,
        StudioPublishRequest request, string key, StudioPublicationSigner? signer, CancellationToken ct) =>
        IdempotentAsync(tx, p, "studio_publish_version", key, new { version, request }, async () =>
        {
            await LockStudioVersionAsync(tx, p, version, ct);
            var draft = await ReadStudioVersionAsync(tx, p, version, ct);
            if (draft is null)
                return Reply.Error(404, "STUDIO_VERSION_UNAVAILABLE");
            var review = await ReadStudioReviewAsync(tx, p, version, ct);
            if (review is null || !review.Approved || review.Id != request.ReviewId || draft.Proof != request.Proof ||
                await ReadStudioPublicationAsync(tx, p, version, ct) is not null)
                return Reply.Error(409, "STUDIO_APPROVAL_CONFLICT");
            if (p.Actor == draft.Author || p.Actor == review.Actor)
                return Reply.Error(403, "STUDIO_PUBLICATION_ACTOR_FORBIDDEN");
            if ((await ReplayStudioProofAsync(tx, p, draft, ct))?.ReasonCode != "FIXTURES_MATCH")
                return Reply.Error(409, "STUDIO_APPROVED_FIXTURE_PROOF_REQUIRED");

            var now = await StudioTimeAsync(tx, ct);
            if (signer is null || !signer.IsValidAt(now) || !await LockStudioSignerAsync(tx, p, signer.Fingerprint, ct))
                return Reply.Error(503, "STUDIO_SIGNER_UNAVAILABLE");

            var publication = Guid.NewGuid();
            var manifest = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = "1.0", purpose = "SYNTHETIC_STUDIO_PUBLICATION", tenantId = p.Tenant, facilityId = p.Facility,
                versionId = version, publicationId = publication, reviewId = review.Id, reviewedAtUtc = review.At,
                authoredBy = draft.Author, reviewedBy = review.Actor, publishedBy = p.Actor,
                referenceProfileLockSha256 = draft.Reference,
                proof = draft.Proof, certificateSha256 = signer.Fingerprint, publishedAtUtc = WireJson.Utc(now)
            }, WireJson.Options);
            var lockSignature = signer.Sign(draft.Lock, now);
            var manifestSignature = signer.Sign(manifest, now);
            if (lockSignature is null || manifestSignature is null)
                return Reply.Error(503, "STUDIO_SIGNER_UNAVAILABLE");
            var manifestHash = WireJson.Sha256(manifest);
            await Execute(tx, """
                INSERT INTO dc.studio_profile_publication (tenant_id,facility_id,version_id,publication_id,review_id,
                    authored_by,reviewed_by,published_by,signer_sha256,manifest,manifest_sha256,lock_signature,
                    manifest_signature,published_at)
                VALUES (@tenant,@facility,@version,@publication,@review,@author,@reviewer,@actor,@signer,
                    @manifest,@manifest_hash,@lock_sig,@manifest_sig,@recorded)
                """, ct, Scope(p, ("version", version), ("publication", publication), ("review", review.Id),
                ("author", draft.Author), ("reviewer", review.Actor), ("actor", p.Actor), ("signer", signer.Fingerprint),
                ("manifest", manifest), ("manifest_hash", manifestHash), ("lock_sig", lockSignature),
                ("manifest_sig", manifestSignature), ("recorded", now)));
            await AuditAsync(tx, p, version, "STUDIO_DRAFT_PUBLISHED", ct);
            return Reply.Body(201, PublicationBody(version, draft.Lock, new(publication, p.Actor, signer.Fingerprint,
                manifest, manifestHash, lockSignature, manifestSignature, WireJson.Utc(now))));
        }, ct);

    internal static async Task<Reply> AuthorizeStudioHandoffAsync(NpgsqlTransaction tx, Principal p, Guid version,
        StudioDeploymentRequest request, string key, StudioPublicationSigner? signer, CancellationToken ct)
    {
        await LockStudioVersionAsync(tx, p, version, ct);
        var draft = await ReadStudioVersionAsync(tx, p, version, ct);
        if (draft is null)
            return Reply.Error(404, "STUDIO_VERSION_UNAVAILABLE");
        var publication = await ReadStudioPublicationAsync(tx, p, version, ct);
        var review = await ReadStudioReviewAsync(tx, p, version, ct);
        if (publication is null || review is null || publication.Id != request.PublicationId ||
            publication.ManifestSha256 != request.ManifestSha256 || draft.Proof.DraftSha256 != request.DraftSha256)
            return Reply.Error(409, "STUDIO_DEPLOYMENT_PROOF_CONFLICT");
        if (p.Actor == draft.Author || p.Actor == review.Actor || p.Actor == publication.Actor)
            return Reply.Error(403, "STUDIO_DEPLOYMENT_ACTOR_FORBIDDEN");
        if ((await ReplayStudioProofAsync(tx, p, draft, ct))?.ReasonCode != "FIXTURES_MATCH")
            return Reply.Error(409, "STUDIO_APPROVED_FIXTURE_PROOF_REQUIRED");

        var now = await StudioTimeAsync(tx, ct);
        if (signer is null || signer.Fingerprint != publication.CertificateSha256 || !signer.IsValidAt(now) ||
            !await LockStudioSignerAsync(tx, p, publication.CertificateSha256, ct))
            return Reply.Error(503, "STUDIO_SIGNER_UNAVAILABLE");

        return await IdempotentAsync(tx, p, "studio_deployment_handoff", key, new { version, request }, async () =>
        {
            var handoff = Guid.NewGuid();
            var expires = now.AddMinutes(5);
            await Execute(tx, """
                INSERT INTO dc.studio_deployment_handoff (tenant_id,facility_id,version_id,handoff_id,publication_id,
                    manifest_sha256,requested_by,created_at,expires_at)
                VALUES (@tenant,@facility,@version,@handoff,@publication,@manifest,@actor,@recorded,@expires)
                """, ct, Scope(p, ("version", version), ("handoff", handoff), ("publication", publication.Id),
                ("manifest", publication.ManifestSha256), ("actor", p.Actor), ("recorded", now), ("expires", expires)));
            await AuditAsync(tx, p, version, "STUDIO_DEPLOYMENT_HANDOFF_RECORDED", ct);
            return Reply.Body(201, new { schemaVersion = "1.0", state = "DEPLOYMENT_HANDOFF_RECORDED", versionId = version,
                handoffId = handoff, publicationId = publication.Id, publication.ManifestSha256, expiresAtUtc = WireJson.Utc(expires) });
        }, ct);
    }

    internal static async Task<Reply> ReadStudioVersionReplyAsync(NpgsqlTransaction tx, Principal p, Guid version,
        CancellationToken ct)
    {
        var draft = await ReadStudioVersionAsync(tx, p, version, ct);
        if (draft is null)
            return Reply.Error(404, "STUDIO_VERSION_UNAVAILABLE");
        var review = await ReadStudioReviewAsync(tx, p, version, ct);
        var publication = await ReadStudioPublicationAsync(tx, p, version, ct);
        return Reply.Body(200, new { schemaVersion = "1.0", versionId = version, referenceProfileLockSha256 = draft.Reference,
            authoredBy = draft.Author, createdAtUtc = draft.At, proof = draft.Proof,
            fixtures = JsonSerializer.Deserialize<StudioFixtureV1[]>(draft.Fixtures, WireJson.Options),
            preview = JsonSerializer.Deserialize<StudioDraftPreviewV1>(draft.Preview, WireJson.Options), review,
            publication = publication is null ? null : PublicationBody(version, draft.Lock, publication) });
    }

    internal static async Task<Reply> ListStudioVersionsAsync(NpgsqlTransaction tx, Principal p, int limit, CancellationToken ct)
    {
        var versions = await Rows(tx, """
            SELECT d.version_id,d.profile_id,d.draft_sha256,d.created_at,
                CASE WHEN pub.publication_id IS NOT NULL THEN 'PUBLISHED'
                     WHEN r.approved THEN 'APPROVED' WHEN r.approved IS FALSE THEN 'REJECTED' ELSE 'DRAFT' END
            FROM dc.studio_profile_version d
            LEFT JOIN dc.studio_profile_review r USING (tenant_id,facility_id,version_id)
            LEFT JOIN dc.studio_profile_publication pub USING (tenant_id,facility_id,version_id)
            WHERE d.tenant_id=@tenant AND d.facility_id=@facility
            ORDER BY d.created_at DESC,d.version_id LIMIT @limit
            """, r => new { versionId = r.GetGuid(0), profileId = r.GetString(1), draftSha256 = r.GetString(2),
                createdAtUtc = WireJson.Utc(r.GetDateTime(3)), state = r.GetString(4) }, ct, Scope(p, ("limit", limit)));
        return Reply.Body(200, new { schemaVersion = "1.0", versions });
    }

    private static bool SafeStudioFixture(StudioFixtureV1 fixture)
    {
        if (fixture.ExpectedObservations.Any(row => row is null || row.Position is not (1 or 2) ||
            row.Code is not ("reference.right" or "reference.left") || row.SourceField is not ("R" or "L") ||
            row.Laterality is not ("RIGHT" or "LEFT") || row.UnitOriginal is not null || row.DecimalScale is < 0 or > 6 ||
            !SafeStudioDecimal(row.ValueOriginal) || !SafeStudioDecimal(row.ValueDecimal)))
            return false;
        var bytes = Convert.FromBase64String(fixture.EvidenceBase64);
        try
        {
            var frame = ReferenceCaptureFrameV2.Parse(bytes);
            return frame.Mode == ReferenceCaptureFrameV2.OnDemand ||
                new[] { "SIM-", "SIMULATED-", "TEST-", "STUDIO-", "TWIN-" }
                    .Any(prefix => frame.SourceMessageId.StartsWith(prefix, StringComparison.Ordinal));
        }
        catch (WireException)
        {
            return bytes.AsSpan().SequenceEqual("DC2|BAD=synthetic\n"u8);
        }
    }

    private static bool SafeStudioDecimal(string? value)
    {
        if (value is not { Length: >= 1 and <= 13 })
            return false;
        var point = value.IndexOf('.');
        return (point < 0 ? value.Length <= 6 : point is >= 1 and <= 6 && value.Length - point is >= 2 and <= 7) &&
            value.Where((_, index) => index != point).All(char.IsAsciiDigit);
    }

    private static object PublicationBody(Guid version, byte[] draftLock, StudioPublication publication) => new
    {
        schemaVersion = "1.0", state = "PUBLISHED", versionId = version, publicationId = publication.Id, publishedBy = publication.Actor,
        publication.ManifestSha256, publication.CertificateSha256, exactDraftLockBase64 = Convert.ToBase64String(draftLock),
        exactManifestBase64 = Convert.ToBase64String(publication.Manifest), lockSignatureBase64 = Convert.ToBase64String(publication.LockSignature),
        manifestSignatureBase64 = Convert.ToBase64String(publication.ManifestSignature), publishedAtUtc = publication.At
    };

    private static Task LockStudioVersionAsync(NpgsqlTransaction tx, Principal p, Guid version, CancellationToken ct) =>
        Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@key,0))", ct,
            ("key", $"studio-version:{p.Tenant:D}:{p.Facility:D}:{version:D}"));

    private static async Task<StudioReferenceParserV1?> LockedStudioReferenceAsync(NpgsqlTransaction tx, Principal p,
        string profile, CancellationToken ct)
    {
        var locked = (await Rows(tx, "SELECT dc.lock_studio_reference(@tenant,@facility,@lock)",
            row => row.GetBoolean(0), ct, Scope(p, ("lock", profile)))).Single();
        return locked ? await StudioReferenceAsync(tx, p, profile, ct) : null;
    }

    private static async Task<bool> LockStudioSignerAsync(NpgsqlTransaction tx, Principal p, string sha, CancellationToken ct) =>
        (await Rows(tx, "SELECT dc.lock_studio_signer(@tenant,@facility,@signer)", row => row.GetBoolean(0), ct,
            Scope(p, ("signer", sha)))).Single();

    private static async Task<DateTimeOffset> StudioTimeAsync(NpgsqlTransaction tx, CancellationToken ct) =>
        DateTimeOffset.ParseExact(await ServerTimeAsync(tx, ct), WireJson.UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal);

    private static async Task<StudioDraftPreviewV1?> ReplayStudioProofAsync(NpgsqlTransaction tx, Principal p,
        StudioStoredVersion evidence, CancellationToken ct)
    {
        var reference = await LockedStudioReferenceAsync(tx, p, evidence.Reference, ct);
        var draft = JsonSerializer.Deserialize<StudioReferenceDraftV1>(evidence.Lock, WireJson.Options);
        var fixtures = JsonSerializer.Deserialize<StudioFixtureV1[]>(evidence.Fixtures, WireJson.Options);
        if (reference is null || draft is null || fixtures is null)
            return null;
        var replay = ReferenceStudio.Preview(draft, reference, fixtures);
        return replay.DraftSha256 == evidence.Proof.DraftSha256 &&
            JsonSerializer.SerializeToUtf8Bytes(replay, WireJson.Options).AsSpan().SequenceEqual(evidence.Preview) ? replay : null;
    }

    private static async Task<StudioStoredVersion?> ReadStudioVersionAsync(NpgsqlTransaction tx, Principal p,
        Guid version, CancellationToken ct) => (await Rows(tx, """
        SELECT reference_profile_lock,draft_lock,fixture_set,preview,draft_sha256,fixture_sha256,preview_sha256,authored_by,created_at
        FROM dc.studio_profile_version WHERE tenant_id=@tenant AND facility_id=@facility AND version_id=@version
        """, r => new StudioStoredVersion(r.GetString(0), r.GetFieldValue<byte[]>(1), r.GetFieldValue<byte[]>(2), r.GetFieldValue<byte[]>(3),
            new(r.GetString(4), r.GetString(5), r.GetString(6)), r.GetGuid(7), WireJson.Utc(r.GetDateTime(8))),
        ct, Scope(p, ("version", version)))).SingleOrDefault();

    private static async Task<StudioStoredReview?> ReadStudioReviewAsync(NpgsqlTransaction tx, Principal p,
        Guid version, CancellationToken ct) => (await Rows(tx, """
        SELECT review_id,reviewed_by,approved,reason_code,reviewed_at FROM dc.studio_profile_review
        WHERE tenant_id=@tenant AND facility_id=@facility AND version_id=@version
        """, r => new StudioStoredReview(r.GetGuid(0), r.GetGuid(1), r.GetBoolean(2), r.GetString(3), WireJson.Utc(r.GetDateTime(4))),
        ct, Scope(p, ("version", version)))).SingleOrDefault();

    private static async Task<StudioPublication?> ReadStudioPublicationAsync(NpgsqlTransaction tx, Principal p,
        Guid version, CancellationToken ct) => (await Rows(tx, """
        SELECT publication_id,published_by,signer_sha256,manifest,manifest_sha256,lock_signature,manifest_signature,published_at
        FROM dc.studio_profile_publication WHERE tenant_id=@tenant AND facility_id=@facility AND version_id=@version
        """, r => new StudioPublication(r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetFieldValue<byte[]>(3), r.GetString(4),
            r.GetFieldValue<byte[]>(5), r.GetFieldValue<byte[]>(6), WireJson.Utc(r.GetDateTime(7))),
        ct, Scope(p, ("version", version)))).SingleOrDefault();

    private sealed record StudioStoredVersion(string Reference, byte[] Lock, byte[] Fixtures, byte[] Preview,
        StudioProofIdentity Proof, Guid Author, string At);
    private sealed record StudioStoredReview(Guid Id, Guid Actor, bool Approved, string ReasonCode, string At);
    private sealed record StudioPublication(Guid Id, Guid Actor, string CertificateSha256, byte[] Manifest,
        string ManifestSha256, byte[] LockSignature, byte[] ManifestSignature, string At);
}
