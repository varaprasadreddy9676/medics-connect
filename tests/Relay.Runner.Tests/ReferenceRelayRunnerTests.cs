using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay;
using DeviceConnect.Relay.Core;
using DeviceConnect.Relay.Receipts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DeviceConnect.Relay.Tests;

public sealed class ReferenceRelayRunnerTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("dc-relay-runner-").FullName;
    private readonly RelayRouteBinding binding = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RecoveryOnlyLeavesRestoredUnsentWorkForManualReconciliation(bool acceptedHandoff)
    {
        var (eventItem, representation) = Example();
        var page = JsonSerializer.SerializeToUtf8Bytes(
            new CanonicalCaptureFeedV2("2.0", [eventItem], "1", false), WireJson.Options);
        var verifier = new ReferenceApplicationVerifier(null, new string('a', 64), TimeProvider.System, _ => null);
        using var inbox = Open(verifier);
        var commit = inbox.CommitFeed(binding, "0", page, [new RelayFetchedRevision(eventItem.EventId, representation)]);
        Assert.Equal(RelayFeedDisposition.Committed, commit.Disposition);
        if (acceptedHandoff)
        {
            var handoff = Assert.Single(commit.Handoffs);
            Assert.True(inbox.ConfirmCloudHandoff(binding,
                new("2.0", "RELAY_ACCEPTED", handoff.HandoffId, eventItem.EventId, eventItem.CreatedAtUtc)));
        }

        using var network = new HttpClient(new TestHandler((request, _) =>
            throw new InvalidOperationException($"Unexpected recovery request: {request.Method} {request.RequestUri?.AbsolutePath}")));
        var cloud = new ReferenceCloudRelay(network, Options());
        var target = new ReferenceRestTarget(network, Options());
        var observed = new List<string>();
        var runner = new ReferenceRelayRunner(Options(), inbox, cloud, target,
            new ReferenceApplicationReconciliation(target, cloud, verifier), TimeProvider.System, observed.Add);

        Assert.Equal(1, await runner.RunReconciliationOnlyAsync(CancellationToken.None));
        Assert.Equal(["RELAY_REFERENCE_MANUAL_RECONCILIATION_REQUIRED"], observed);
        Assert.Equal("1", inbox.ReadCursor());
        var status = Assert.IsType<RelayEventStatus>(inbox.ReadStatus(eventItem.EventId));
        Assert.Equal(acceptedHandoff ? RelayEventState.Ready : RelayEventState.InboxDurable, status.State);
        Assert.Equal(0, status.Attempts);
    }

    [Fact]
    public async Task CloudHandoffMustCommitBeforeTargetSendAndAmbiguousTargetIsNeverReposted()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var options = Options();
        var (eventItem, representation) = Example();
        var handoffCanCommit = false;
        var handoffCommitted = false;
        var targetPosts = 0;
        Guid handoff = default;

        using var cloudClient = new HttpClient(new TestHandler(async (request, token) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            Assert.StartsWith($"/api/v2/relay/routes/{binding.RouteId:D}/", path, StringComparison.Ordinal);
            if (path.EndsWith("/feed", StringComparison.Ordinal))
            {
                var initial = request.RequestUri.Query.Contains("after=0&", StringComparison.Ordinal);
                return Json(new CanonicalCaptureFeedV2("2.0", initial ? [eventItem] : [], "1", false));
            }
            if (path.EndsWith("/representation", StringComparison.Ordinal))
                return JsonBytes(representation);
            Assert.Equal($"/api/v2/relay/routes/{binding.RouteId:D}/events/{eventItem.EventId:D}/handoff", path);
            var body = JsonSerializer.Deserialize<RelayHandoffRequestV2>(
                await request.Content!.ReadAsByteArrayAsync(token), WireJson.Options)!;
            Assert.Equal(eventItem.RepresentationSha256, body.RepresentationSha256);
            if (handoff == Guid.Empty)
                handoff = body.HandoffId;
            Assert.Equal(handoff, body.HandoffId);
            if (!handoffCanCommit)
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            handoffCommitted = true;
            return Json(new RelayCloudHandoffAcceptanceV2("2.0", "RELAY_ACCEPTED", handoff, eventItem.EventId,
                eventItem.CreatedAtUtc));
        }, binding));
        using var targetClient = new HttpClient(new TestHandler(async (request, token) =>
        {
            Assert.True(handoffCommitted);
            Assert.Equal(options.TargetEndpoint, request.RequestUri);
            Assert.Equal(handoff.ToString("D"), Header(request, "X-DeviceConnect-Handoff"));
            Assert.Equal(eventItem.RepresentationSha256, Header(request, "X-DeviceConnect-Representation-Sha256"));
            Assert.Equal(representation, await request.Content!.ReadAsByteArrayAsync(token));
            targetPosts++;
            return new HttpResponseMessage(HttpStatusCode.BadGateway);
        }));

        using var inbox = Open(new ReferenceApplicationVerifier(null, new string('a', 64), TimeProvider.System, _ => null));
        var cloud = new ReferenceCloudRelay(cloudClient, options);
        var target = new ReferenceRestTarget(targetClient, options);
        var runner = new ReferenceRelayRunner(options, inbox, cloud, target, null, TimeProvider.System, _ => { });

        await Assert.ThrowsAsync<RelayCloudRefusal>(() => runner.RunCycleAsync(deadline.Token));
        Assert.Equal(0, targetPosts);
        Assert.Equal("1", inbox.ReadCursor());
        Assert.Equal(RelayEventState.InboxDurable, inbox.ReadStatus(eventItem.EventId)?.State);
        handoffCanCommit = true;
        Assert.True(await runner.RunCycleAsync(deadline.Token));
        Assert.True(await runner.RunCycleAsync(deadline.Token));
        Assert.Equal(RelayEventState.Uncertain, inbox.ReadStatus(eventItem.EventId)?.State);
        Assert.Equal(1, targetPosts);
        Assert.Empty(inbox.ReadPendingApplicationNotices());
    }

    [Fact]
    public async Task PrivateTargetSignedCommitProofIsForwardedExactlyAfterTransportAcknowledgement()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var signerKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=Synthetic target app signer", signerKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var signer = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
        var options = Options() with { TargetReceiptSignerSha256 = WireJson.Sha256(signer.RawData) };
        var (eventItem, representation) = Example();
        var cloudAcceptance = Guid.NewGuid();
        Guid acceptedHandoff = default;
        Guid sentAttempt = default;
        string? sentKey = null;
        byte[]? signedEvidence = null;
        var cloudReports = 0;
        var targetPosts = 0;
        var targetReads = 0;
        var recoveryOnly = false;

        using var cloudClient = new HttpClient(new TestHandler(async (http, token) =>
        {
            var path = http.RequestUri!.AbsolutePath;
            if (recoveryOnly)
                Assert.True(path.EndsWith("/representation", StringComparison.Ordinal) ||
                    path.EndsWith("/application-receipt", StringComparison.Ordinal));
            if (path.EndsWith("/feed", StringComparison.Ordinal))
            {
                var initial = http.RequestUri.Query.Contains("after=0&", StringComparison.Ordinal);
                return Json(new CanonicalCaptureFeedV2("2.0", initial ? [eventItem] : [], "1", false));
            }
            if (path.EndsWith("/representation", StringComparison.Ordinal))
                return JsonBytes(representation);
            if (path.EndsWith("/handoff", StringComparison.Ordinal))
            {
                var body = JsonSerializer.Deserialize<RelayHandoffRequestV2>(
                    await http.Content!.ReadAsByteArrayAsync(token), WireJson.Options)!;
                acceptedHandoff = body.HandoffId;
                return Json(new RelayCloudHandoffAcceptanceV2("2.0", "RELAY_ACCEPTED", acceptedHandoff, eventItem.EventId,
                    eventItem.CreatedAtUtc));
            }

            Assert.EndsWith("/application-receipt", path, StringComparison.Ordinal);
            var envelope = await http.Content!.ReadAsByteArrayAsync(token);
            Assert.Equal(signedEvidence, envelope);
            var submission = Assert.IsType<RelayTargetReceiptSubmissionV2>(RelayTargetReceiptSubmissionV2.Decode(envelope));
            var proof = Assert.IsType<RelayTargetReceiptV2>(RelayTargetProof.Verify(submission,
                options.TargetReceiptSignerSha256!, new string('b', 64), DateTimeOffset.UtcNow));
            cloudReports++;
            return Json(new RelayTargetReceiptAcceptanceV2("2.0", "APPLICATION_RECEIPT_RECORDED", proof.EventId,
                proof.ApplicationReceiptId, cloudAcceptance, WireJson.Sha256(envelope), WireJson.Utc(DateTimeOffset.UtcNow)));
        }, binding));
        using var receiver = new HttpClient(new TestHandler(async (http, token) =>
        {
            if (http.Method == HttpMethod.Get)
            {
                targetReads++;
                Assert.Equal($"/api/v2/reference-relay/receipts/{eventItem.EventId:D}", http.RequestUri!.AbsolutePath);
                return signedEvidence is null ? new HttpResponseMessage(HttpStatusCode.NotFound) : JsonBytes(signedEvidence);
            }

            Assert.False(recoveryOnly, "Recovery-only must not POST to the private target.");
            targetPosts++;
            sentAttempt = Guid.Parse(Header(http, "X-DeviceConnect-Attempt"));
            sentKey = Header(http, "Idempotency-Key");
            var bytes = await http.Content!.ReadAsByteArrayAsync(token);
            Assert.Equal(representation, bytes);
            await using var durable = new FileStream(Path.Combine(directory, "receiver-commit"), FileMode.CreateNew,
                FileAccess.Write, FileShare.None);
            await durable.WriteAsync(bytes, token);
            durable.Flush(flushToDisk: true);
            return Json(new RelayTargetTransportReceipt("2.0", "TRANSPORT_ACCEPTED", binding.RouteId, acceptedHandoff,
                eventItem.EventId, sentAttempt, eventItem.RepresentationSha256), HttpStatusCode.Accepted);
        }));

        RelayInbox? journal = null;
        var verifier = new ReferenceApplicationVerifier(options.TargetReceiptSignerSha256, new string('b', 64),
            TimeProvider.System, id => journal?.ReadCloudAcceptedHandoff(id));
        using (journal = Open(verifier))
        {
            var target = new ReferenceRestTarget(receiver, options);
            var cloud = new ReferenceCloudRelay(cloudClient, options);
            var reconciler = new ReferenceApplicationReconciliation(target, cloud, verifier);
            var runner = new ReferenceRelayRunner(options, journal, cloud, target, reconciler, TimeProvider.System, _ => { });
            Assert.True(await runner.RunCycleAsync(deadline.Token));
            Assert.Equal(RelayEventState.TransportAccepted, journal.ReadStatus(eventItem.EventId)?.State);
            Assert.Equal(0, cloudReports);
            var evidence = new RelayTargetReceiptV2("2.0", binding.TenantId, binding.FacilityId, binding.RelayId,
                binding.RouteId, binding.DestinationId, "1", acceptedHandoff, eventItem.EventId, eventItem.ResultId,
                eventItem.Revision, eventItem.RepresentationSha256, sentAttempt, sentKey!, Guid.NewGuid(),
                "APPLICATION_CONFIRMED", "fixture:receiver-commit", WireJson.Utc(DateTimeOffset.UtcNow));
            signedEvidence = Sign(evidence with { HandoffId = Guid.NewGuid() }, signer);
            Assert.True(await runner.RunCycleAsync(deadline.Token));
            Assert.Equal(0, cloudReports);
            signedEvidence = Sign(evidence, signer);
            var readsBeforeRecovery = targetReads;
            recoveryOnly = true;
            Assert.Equal(0, await runner.RunReconciliationOnlyAsync(deadline.Token));
            Assert.Equal(readsBeforeRecovery + 1, targetReads);
            Assert.Equal(RelayEventState.ApplicationConfirmed, journal.ReadStatus(eventItem.EventId)?.State);
            Assert.Empty(journal.ReadPendingApplicationNotices());
            Assert.Equal(1, cloudReports);
            Assert.Equal(1, targetPosts);
        }
    }

    [Fact]
    public async Task ActualLoopbackTlsHonorsPinnedLeafAndDoesNotFollowRedirect()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var now = DateTimeOffset.UtcNow;
        using var rootKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Synthetic target root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var server = Leaf(ca, now, clientAuth: false);
        using var client = Leaf(ca, now, clientAuth: true);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
        {
            https.ServerCertificate = server;
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            https.ClientCertificateValidation = (presented, _, _) => presented.RawData.AsSpan().SequenceEqual(client.RawData);
        })));
        await using var host = builder.Build();
        var unexpected = 0;
        host.MapGet(ReferenceRelayOptions.TargetPath, () => Results.Redirect("/unexpected"));
        host.MapGet("/unexpected", () =>
        {
            Interlocked.Increment(ref unexpected);
            return Results.NoContent();
        });
        await host.StartAsync(timeout.Token);
        var listening = host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        var endpoint = new Uri(new Uri(listening), ReferenceRelayOptions.TargetPath);
        using var approved = RelayHttps.Create(endpoint, ca, client, IPAddress.Loopback, WireJson.Sha256(server.RawData));
        using var response = await approved.GetAsync(endpoint, timeout.Token);
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(0, unexpected);
        using var refused = RelayHttps.Create(endpoint, ca, client, IPAddress.Loopback, new string('f', 64));
        await Assert.ThrowsAsync<HttpRequestException>(() => refused.GetAsync(endpoint, timeout.Token));
    }

    private static X509Certificate2 Leaf(X509Certificate2 ca, DateTimeOffset now, bool clientAuth)
    {
        using var key = RSA.Create(2048);
        var enrollment = new CertificateRequest("CN=Synthetic TLS fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        enrollment.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        enrollment.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        enrollment.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(clientAuth ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1")], true));
        if (!clientAuth)
        {
            var host = new SubjectAlternativeNameBuilder();
            host.AddIpAddress(IPAddress.Loopback);
            enrollment.CertificateExtensions.Add(host.Build());
        }
        using var leaf = enrollment.Create(ca, now.AddHours(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
        return leaf.CopyWithPrivateKey(key);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("9223372036854775807")]
    [InlineData("02")]
    public async Task CloudSuccessWithMissingStaleOrNoncanonicalGrantIsRefused(string? responseEpoch)
    {
        using var client = new HttpClient(new TestHandler((request, _) =>
        {
            var response = Json(new CanonicalCaptureFeedV2("2.0", [], "0", false));
            var expected = new RelayGrantExpectation(binding.RelayId, binding.Version);
            Assert.Equal(expected.EpochText, Header(request, RelayGrantExpectation.GrantEpochHeader));
            response.Headers.Add(RelayGrantExpectation.RelayIdHeader, binding.RelayId.ToString("D"));
            if (responseEpoch is not null)
                response.Headers.Add(RelayGrantExpectation.GrantEpochHeader, responseEpoch);
            return Task.FromResult(response);
        }));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            new ReferenceCloudRelay(client, Options()).ReadPageAsync("0", CancellationToken.None));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CloudReadinessRequiresExactRouteAndDestinationEvenWithoutEvents(bool wrongDestination)
    {
        using var client = new HttpClient(new TestHandler((request, _) =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal($"/api/v2/relay/routes/{binding.RouteId:D}/binding", request.RequestUri!.AbsolutePath);
            return Task.FromResult(Json(new RelayRouteBindingStatusV2("2.0", binding.TenantId, binding.FacilityId,
                binding.RelayId, binding.RouteId, wrongDestination ? Guid.NewGuid() : binding.DestinationId,
                new RelayGrantExpectation(binding.RelayId, binding.Version).EpochText)));
        }, binding));
        var cloud = new ReferenceCloudRelay(client, Options());
        if (wrongDestination)
            await Assert.ThrowsAsync<InvalidDataException>(() => cloud.CheckBindingAsync(CancellationToken.None));
        else
            await cloud.CheckBindingAsync(CancellationToken.None);
    }

    [Theory]
    [InlineData("4", "0", "0", true)]
    [InlineData("7", "6", "5", true)]
    [InlineData("3", "0", "0", true)]
    [InlineData("7", "0", "5", false)]
    [InlineData("7", "4", "0", false)]
    public async Task RestoredCoverageRequiresScopedAndConsistentCloudCursors(string feed, string handoff,
        string application, bool valid)
    {
        var expected = new RelayRecoveryCoverageV2("2.0", binding.RouteId, binding.DestinationId,
            "4", feed, handoff, application);
        using var client = new HttpClient(new TestHandler((request, _) =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal($"/api/v2/relay/routes/{binding.RouteId:D}/recovery-coverage", request.RequestUri!.AbsolutePath);
            Assert.Equal("?after=4", request.RequestUri.Query);
            return Task.FromResult(Json(expected));
        }, binding));
        var cloud = new ReferenceCloudRelay(client, Options());
        if (valid)
            Assert.Equal(expected, await cloud.ReadRecoveryCoverageAsync("4", CancellationToken.None));
        else
            await Assert.ThrowsAsync<InvalidDataException>(() => cloud.ReadRecoveryCoverageAsync("4", CancellationToken.None));
    }

    [Fact]
    public void RestoredJournalIsStagedWithDurableHoldAndInvalidOrExistingStateIsNeverInstalled()
    {
        if (!OperatingSystem.IsLinux())
            return;
        var configuration = PrivateDirectory("restore-config");
        var sourceDirectory = PrivateDirectory("restore-source");
        var snapshotDirectory = PrivateDirectory("restore-snapshot");
        var sourcePath = Path.Combine(sourceDirectory, "relay.sqlite");
        var snapshotPath = Path.Combine(snapshotDirectory, "backup.sqlite");
        var (eventItem, representation) = Example();
        var page = JsonSerializer.SerializeToUtf8Bytes(
            new CanonicalCaptureFeedV2("2.0", [eventItem], "1", false), WireJson.Options);
        var verifier = new ReferenceApplicationVerifier(null, new string('a', 64), TimeProvider.System, _ => null);
        using (var source = new RelayInbox(sourcePath, binding, key, TimeProvider.System, verifier, minimumFreeBytes: 0))
        {
            Assert.Equal(RelayFeedDisposition.Committed,
                source.CommitFeed(binding, "0", page, [new RelayFetchedRevision(eventItem.EventId, representation)]).Disposition);
        }
        RelayInbox.BackupSnapshot(sourcePath, snapshotPath, binding, key);

        var stateDirectory = PrivateDirectory("restore-fresh-state");
        var options = Options() with { StateDirectory = stateDirectory };
        ProtectedRelayFiles.StageRestoredJournal(configuration, options, key, snapshotPath);
        Assert.True(ProtectedRelayFiles.HasRestoreHold(stateDirectory));
        using (var restored = new RelayInbox(Path.Combine(stateDirectory, "relay.sqlite"), binding, key,
                   TimeProvider.System, verifier, minimumFreeBytes: 0))
        {
            Assert.Equal("1", restored.ReadCursor());
            Assert.Single(restored.ReadPendingHandoffs());
        }

        var wrongKeyState = PrivateDirectory("restore-wrong-key-state");
        Assert.Throws<CryptographicException>(() => ProtectedRelayFiles.StageRestoredJournal(configuration,
            Options() with { StateDirectory = wrongKeyState }, RandomNumberGenerator.GetBytes(32), snapshotPath));
        Assert.False(File.Exists(Path.Combine(wrongKeyState, "relay.sqlite")));
        Assert.False(ProtectedRelayFiles.HasRestoreHold(wrongKeyState));

        var corruptDirectory = PrivateDirectory("restore-corrupt-snapshot");
        var corruptPath = Path.Combine(corruptDirectory, "corrupt.sqlite");
        File.WriteAllBytes(corruptPath, "This is not a SQLite journal."u8.ToArray());
        File.SetUnixFileMode(corruptPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var corruptState = PrivateDirectory("restore-corrupt-state");
        Assert.Throws<SqliteException>(() => ProtectedRelayFiles.StageRestoredJournal(configuration,
            Options() with { StateDirectory = corruptState }, key, corruptPath));
        Assert.False(File.Exists(Path.Combine(corruptState, "relay.sqlite")));

        var occupiedState = PrivateDirectory("restore-occupied-state");
        var occupiedPath = Path.Combine(occupiedState, "relay.sqlite");
        using (var existing = new RelayInbox(occupiedPath, binding, key, TimeProvider.System, verifier, minimumFreeBytes: 0))
            Assert.Equal("0", existing.ReadCursor());
        var originalDatabase = File.ReadAllBytes(occupiedPath);
        Assert.Throws<IOException>(() => ProtectedRelayFiles.StageRestoredJournal(configuration,
            Options() with { StateDirectory = occupiedState }, key, snapshotPath));
        Assert.Equal(originalDatabase, File.ReadAllBytes(occupiedPath));
    }

    [Fact]
    public void RestoreHoldRequiresEmptyPendingInspectionAndMatchingCloudCoverage()
    {
        if (!OperatingSystem.IsLinux())
            return;
        var configuration = PrivateDirectory("approval-config");
        var sourceDirectory = PrivateDirectory("approval-source");
        var snapshotDirectory = PrivateDirectory("approval-snapshot");
        var sourcePath = Path.Combine(sourceDirectory, "relay.sqlite");
        var snapshotPath = Path.Combine(snapshotDirectory, "source.sqlite");
        var stateDirectory = PrivateDirectory("approval-state");
        var options = Options() with { StateDirectory = stateDirectory };
        var (eventItem, representation) = Example();
        var page = JsonSerializer.SerializeToUtf8Bytes(
            new CanonicalCaptureFeedV2("2.0", [eventItem], "1", false), WireJson.Options);
        var verifier = new EvidenceFixture();
        using (var source = new RelayInbox(sourcePath, binding, key, TimeProvider.System, verifier, minimumFreeBytes: 0))
        {
            Assert.Equal(RelayFeedDisposition.Committed,
                source.CommitFeed(binding, "0", page, [new RelayFetchedRevision(eventItem.EventId, representation)]).Disposition);
        }
        RelayInbox.BackupSnapshot(sourcePath, snapshotPath, binding, key);
        ProtectedRelayFiles.StageRestoredJournal(configuration, options, key, snapshotPath);
        var journalPath = Path.Combine(stateDirectory, "relay.sqlite");

        var pending = RelayInbox.InspectPending(journalPath, binding, key);
        var covered = new RelayRecoveryCoverageV2("2.0", binding.RouteId, binding.DestinationId,
            "0", "1", "1", "1");
        Assert.NotEmpty(pending.Items);
        Assert.Throws<InvalidDataException>(() => ProtectedRelayFiles.ReleaseRestoreHold(options, pending,
            covered, "case-pending", DateTimeOffset.UtcNow));
        Assert.True(ProtectedRelayFiles.HasRestoreHold(stateDirectory));

        using (var restored = new RelayInbox(journalPath, binding, key, TimeProvider.System, verifier, minimumFreeBytes: 0))
        {
            var handoff = Assert.Single(restored.ReadPendingHandoffs());
            Assert.True(restored.ConfirmCloudHandoff(binding,
                new("2.0", "RELAY_ACCEPTED", handoff.HandoffId, handoff.EventId, eventItem.CreatedAtUtc)));
            var claim = Assert.IsType<RelaySendClaim>(restored.ClaimNext());
            Assert.NotNull(restored.PrepareSend(claim));
            Assert.True(restored.RecordTransportAccepted(claim));
            var evidence = new RelayApplicationEvidenceV2("2.0", binding, claim.EventId, claim.ResultId, claim.Revision,
                claim.AttemptId, claim.IdempotencyKey, Guid.NewGuid(), "APPLICATION_CONFIRMED", "fixture:confirmed",
                WireJson.Utc(DateTimeOffset.UtcNow), eventItem.RepresentationSha256);
            var exactEvidence = JsonSerializer.SerializeToUtf8Bytes(evidence, WireJson.Options);
            Assert.True(restored.RecordApplicationEvidence(exactEvidence));
            var notice = Assert.Single(restored.ReadPendingApplicationNotices());
            Assert.True(restored.ConfirmCloudApplicationNotice(new("2.0", binding, claim.EventId,
                evidence.ApplicationReceiptId, Guid.NewGuid(), notice.AuthenticatedEvidenceSha256,
                WireJson.Utc(DateTimeOffset.UtcNow))));
        }

        var settled = RelayInbox.InspectPending(journalPath, binding, key);
        Assert.Empty(settled.Items);
        Assert.Equal("1", settled.JournalCursor);
        Assert.Throws<InvalidDataException>(() => ProtectedRelayFiles.ReleaseRestoreHold(options, settled,
            covered with { AfterCursor = "1", FeedHeadCursor = "2", HandoffHeadBeyondCursor = "0",
                ApplicationHeadBeyondCursor = "0" }, "case-cloud-gap", DateTimeOffset.UtcNow));
        Assert.True(ProtectedRelayFiles.HasRestoreHold(stateDirectory));

        var settledCoverage = new RelayRecoveryCoverageV2("2.0", binding.RouteId, binding.DestinationId,
            "1", "1", "0", "0");
        ProtectedRelayFiles.ReleaseRestoreHold(options, settled, settledCoverage, "case-restore-001", DateTimeOffset.UtcNow);
        Assert.False(ProtectedRelayFiles.HasRestoreHold(stateDirectory));
        var approvalPath = Path.Combine(stateDirectory, "restore-approved.json");
        Assert.True(File.Exists(approvalPath));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(approvalPath));
        using (var approval = JsonDocument.Parse(File.ReadAllBytes(approvalPath)))
            Assert.Equal("case-restore-001", approval.RootElement.GetProperty("caseId").GetString());

        var exactApproval = File.ReadAllBytes(approvalPath);
        var holdPath = Path.Combine(stateDirectory, "restore.pending");
        File.WriteAllText(holdPath, "recovery approval retry\n");
        File.SetUnixFileMode(holdPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.Throws<InvalidDataException>(() => ProtectedRelayFiles.ReleaseRestoreHold(options, settled,
            settledCoverage, "case-different", DateTimeOffset.UtcNow));
        Assert.True(ProtectedRelayFiles.HasRestoreHold(stateDirectory));
        ProtectedRelayFiles.ReleaseRestoreHold(options, settled, settledCoverage, "case-restore-001",
            DateTimeOffset.UtcNow.AddMinutes(1));
        Assert.False(ProtectedRelayFiles.HasRestoreHold(stateDirectory));
        Assert.Equal(exactApproval, File.ReadAllBytes(approvalPath));
    }

    private sealed class EvidenceFixture : IRelayApplicationEvidenceVerifier
    {
        public RelayApplicationEvidenceV2? Verify(RelayRouteBinding expected, ReadOnlyMemory<byte> exactEvidence)
        {
            var evidence = JsonSerializer.Deserialize<RelayApplicationEvidenceV2>(exactEvidence.Span, WireJson.Options);
            return evidence?.Binding == expected ? evidence : null;
        }
    }

    private string PrivateDirectory(string name)
    {
        var path = Path.Combine(directory, name);
        Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private static byte[] Sign(RelayTargetReceiptV2 receipt, X509Certificate2 signer)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options);
        var cms = new SignedCms(new ContentInfo(bytes), detached: true);
        cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly,
        });
        return new RelayTargetReceiptSubmissionV2(Convert.ToBase64String(bytes), Convert.ToBase64String(cms.Encode())).Encode();
    }

    private (CanonicalCaptureEventV2 Event, byte[] Body) Example()
    {
        var id = Guid.NewGuid();
        var now = WireJson.Utc(DateTimeOffset.UtcNow);
        var digest = WireJson.Sha256("fixture"u8);
        var representation = new CanonicalCaptureV2("2.0", id, 1, "SYNTHETIC_CAPTURE",
            new(Guid.NewGuid(), Guid.NewGuid(), 1, "1", digest, new("urn:fixture", "ORDER", "SYNTHETIC"), null),
            new("REFERENCE_CAPTURE", [CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", "15.0"),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", "16.00")]),
            new(Guid.NewGuid(), Guid.NewGuid(), "FIXTURE", "FINAL", "UNSOLICITED", null, Guid.NewGuid(), Guid.NewGuid(),
                Guid.NewGuid(), Guid.NewGuid(), "1", "1", digest, digest, Guid.NewGuid(), "2.0.0", digest, digest,
                "2.0.0", digest, new("UNAVAILABLE", null, null), now, now),
            new("TECHNICALLY_ELIGIBLE", Guid.NewGuid(), digest, Guid.NewGuid(), 1, Guid.NewGuid(), "FIXTURE_APPROVED", now));
        var body = JsonSerializer.SerializeToUtf8Bytes(representation, WireJson.Options);
        return (new("2.0", Guid.NewGuid(), binding.DestinationId, "1", "CAPTURE_RESULT_ELIGIBLE", id, 1,
            WireJson.Sha256(body), $"/api/v2/results/{id:D}/revisions/1", now), body);
    }

    private static string Header(HttpRequestMessage request, string name) => request.Headers.GetValues(name).Single();

    private ReferenceRelayOptions Options() => new("2.0", true, binding, new Uri("https://localhost:8445/"), new string('a', 64),
        new Uri("https://localhost:8446" + ReferenceRelayOptions.TargetPath), "127.0.0.1", new string('b', 64),
        new string('c', 64), WireJson.Utc(DateTimeOffset.UtcNow.AddHours(1)), directory);

    private RelayInbox Open(IRelayApplicationEvidenceVerifier verifier) =>
        new(Path.Combine(directory, "relay.sqlite"), binding, key, TimeProvider.System, verifier, minimumFreeBytes: 0);

    private static HttpResponseMessage Json<T>(T value, HttpStatusCode status = HttpStatusCode.OK) =>
        JsonBytes(JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options), status);

    private static HttpResponseMessage JsonBytes(byte[] bytes, HttpStatusCode status = HttpStatusCode.OK) => new(status)
    {
        Content = new ByteArrayContent(bytes) { Headers = { ContentType = new MediaTypeHeaderValue("application/json") } },
    };

    public void Dispose() => Directory.Delete(directory, recursive: true);

    private sealed class TestHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle,
        RelayRouteBinding? grant = null) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = await handle(request, cancellationToken);
            if (grant is not null)
            {
                var expected = new RelayGrantExpectation(grant.RelayId, grant.Version);
                Assert.Equal(expected.RelayId.ToString("D"), Header(request, RelayGrantExpectation.RelayIdHeader));
                Assert.Equal(expected.EpochText, Header(request, RelayGrantExpectation.GrantEpochHeader));
                response.Headers.Add(RelayGrantExpectation.RelayIdHeader, expected.RelayId.ToString("D"));
                response.Headers.Add(RelayGrantExpectation.GrantEpochHeader, expected.EpochText);
            }
            return response;
        }
    }
}
