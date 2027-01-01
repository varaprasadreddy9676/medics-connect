using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;

namespace DeviceConnect.Relay;

internal sealed class ReferenceRelayRunner(ReferenceRelayOptions options, RelayInbox inbox, ReferenceCloudRelay cloud,
    ReferenceRestTarget target, IReferenceApplicationReconciliation? reconciliation, TimeProvider clock, Action<string> observe)
{
    private const int MaxTargetSendsPerCycle = 4;
    private string reconciliationCursor = "0";

    internal async Task<int> RunAsync(CancellationToken stop)
    {
        var delay = TimeSpan.FromSeconds(1);
        string? previous = null;
        while (!stop.IsCancellationRequested)
        {
            var left = options.ExpiresAt - clock.GetUtcNow();
            if (left <= TimeSpan.Zero)
            {
                observe("RELAY_REFERENCE_GRANT_EXPIRED");
                return 1;
            }

            using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop);
            budget.CancelAfter(left < TimeSpan.FromMinutes(2) ? left : TimeSpan.FromMinutes(2));
            string status;
            try
            {
                status = await RunCycleAsync(budget.Token) ? inbox.ReadQueueState() switch
                {
                    RelayQueueState.ReconciliationRequired => "RELAY_REFERENCE_RECONCILIATION_REQUIRED",
                    RelayQueueState.AwaitingApplication => "RELAY_REFERENCE_AWAITING_APPLICATION",
                    RelayQueueState.Pending => "RELAY_REFERENCE_PENDING",
                    _ => "RELAY_REFERENCE_SYNCED",
                } : "RELAY_REFERENCE_STORAGE_HELD";
                delay = TimeSpan.FromSeconds(1);
            }
            catch (RelayCloudRefusal error) when (!error.Retryable)
            {
                observe("RELAY_CLOUD_SCOPE_OR_CONTRACT_REFUSED");
                return 1;
            }
            catch (Exception error) when (!stop.IsCancellationRequested &&
                error is RelayCloudRefusal or HttpRequestException or OperationCanceledException)
            {
                status = "RELAY_CLOUD_OR_NETWORK_UNAVAILABLE";
                var retryAfter = error is RelayCloudRefusal refused ? refused.RetryAfter.TotalSeconds : 0;
                delay = TimeSpan.FromSeconds(Math.Min(30, Math.Max(delay.TotalSeconds * 2, retryAfter)));
            }

            if (status != previous)
            {
                observe(status);
                previous = status;
            }
            await Task.Delay(delay, stop);
        }
        return 0;
    }

    internal async Task<bool> RunCycleAsync(CancellationToken ct)
    {
        if (clock.GetUtcNow() >= options.ExpiresAt)
            return false;

        inbox.RecoverExpiredClaims();
        await ReportHandoffsAsync(ct);
        var after = inbox.ReadCursor();
        var page = await cloud.ReadPageAsync(after, ct);
        var revisions = new List<RelayFetchedRevision>(page.Value.Items.Length);
        foreach (var item in page.Value.Items)
        {
            var bytes = await cloud.ReadRepresentationAsync(item.EventId, ct);
            if (WireJson.Sha256(bytes) != item.RepresentationSha256)
                throw new InvalidDataException("A cloud representation changed before inbox commit.");
            revisions.Add(new RelayFetchedRevision(item.EventId, bytes));
        }

        RelayFeedCommit result;
        try
        {
            result = inbox.CommitFeed(options.Binding, after, page.ExactJson, revisions);
        }
        finally
        {
            foreach (var item in revisions)
                CryptographicOperations.ZeroMemory(item.ExactBody);
        }

        if (result.Disposition is not (RelayFeedDisposition.Committed or RelayFeedDisposition.ExactReplay or
            RelayFeedDisposition.StorageUnavailable))
            throw new InvalidDataException("The relay inbox refused the cloud cursor or exact event identity.");
        var hasCapacity = result.Disposition != RelayFeedDisposition.StorageUnavailable;
        await ReportHandoffsAsync(ct);

        for (var count = 0; count < MaxTargetSendsPerCycle && clock.GetUtcNow() < options.ExpiresAt; count++)
        {
            var claim = inbox.ClaimNext();
            if (claim is null)
                break;
            await DeliverAsync(claim, ct);
        }

        if (reconciliation is not null)
            await ReconcileAsync(ct);

        return hasCapacity;
    }

    internal async Task<int> RunReconciliationOnlyAsync(CancellationToken stop)
    {
        var available = options.ExpiresAt - clock.GetUtcNow();
        if (available <= TimeSpan.Zero)
        {
            observe("RELAY_REFERENCE_GRANT_EXPIRED");
            return 1;
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop);
        budget.CancelAfter(available < TimeSpan.FromMinutes(1) ? available : TimeSpan.FromMinutes(1));
        try
        {
            // Expired durable send intents can enter the existing read-only reconciliation path.
            inbox.RecoverExpiredClaims();
            if (reconciliation is not null)
                await ReconcileAsync(budget.Token);
            stop.ThrowIfCancellationRequested();
            if (inbox.ReadCursor() != "0" && inbox.ReadQueueState() == RelayQueueState.Settled)
            {
                observe("RELAY_REFERENCE_LOCAL_RECONCILIATION_COMPLETE");
                return 0;
            }
        }
        catch (Exception error) when (!stop.IsCancellationRequested &&
            error is RelayCloudRefusal or HttpRequestException or OperationCanceledException)
        {
            observe("RELAY_REFERENCE_APPLICATION_RECONCILIATION_UNAVAILABLE");
        }
        observe("RELAY_REFERENCE_MANUAL_RECONCILIATION_REQUIRED");
        return 1;
    }

    private async Task ReportHandoffsAsync(CancellationToken ct)
    {
        foreach (var pending in inbox.ReadPendingHandoffs(limit: 16))
        {
            var proof = await cloud.PostHandoffAsync(pending, ct);
            if (!inbox.ConfirmCloudHandoff(options.Binding, proof))
                throw new InvalidDataException("The cloud acknowledgement did not match a durable relay handoff.");
        }
    }

    private async Task DeliverAsync(RelaySendClaim claim, CancellationToken ct)
    {
        var handoff = inbox.ReadCloudAcceptedHandoff(claim.EventId) ??
            throw new InvalidDataException("The send claim does not have a cloud-accepted handoff.");
        byte[] current;
        try
        {
            current = await cloud.ReadRepresentationAsync(claim.EventId, ct);
        }
        catch
        {
            inbox.ReleaseUnsent(claim);
            throw;
        }

        var currentDigest = WireJson.Sha256(current);
        CryptographicOperations.ZeroMemory(current);
        if (currentDigest != handoff.RepresentationSha256)
        {
            inbox.ReleaseUnsent(claim);
            throw new InvalidDataException("The fresh route authorization did not match the original representation.");
        }

        if (ct.IsCancellationRequested || clock.GetUtcNow() >= options.ExpiresAt)
        {
            inbox.ReleaseUnsent(claim);
            return;
        }

        var intent = inbox.PrepareSend(claim);
        if (intent is null)
            return;

        try
        {
            if (await target.PostTransportAsync(intent, handoff, ct))
                inbox.RecordTransportAccepted(claim);
            else
                inbox.RecordUncertain(claim);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or HttpRequestException or OperationCanceledException or JsonException)
        {
            inbox.RecordUncertain(claim);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(intent.Representation);
            CryptographicOperations.ZeroMemory(intent.OriginalEventJson);
        }
    }

    private async Task ReconcileAsync(CancellationToken ct)
    {
        var page = inbox.ReadReconciliationPage(reconciliationCursor, limit: 4);
        reconciliationCursor = page.Items.Count < 4 ? "0" : page.NextCursor;
        foreach (var pending in page.Items)
        {
            var handoff = inbox.ReadCloudAcceptedHandoff(pending.PriorAttempt.EventId) ??
                throw new InvalidDataException("Private target reconciliation requires a cloud-accepted handoff.");
            var current = await cloud.ReadRepresentationAsync(handoff.EventId, ct);
            var digest = WireJson.Sha256(current);
            CryptographicOperations.ZeroMemory(current);
            if (digest != handoff.RepresentationSha256)
                throw new InvalidDataException("Reconciliation found different cloud representation bytes.");

            try
            {
                var evidence = await reconciliation!.ReadExactEvidenceAsync(handoff, ct);
                if (evidence is not null && !inbox.RecordApplicationEvidence(evidence))
                    observe("RELAY_REFERENCE_APPLICATION_EVIDENCE_REFUSED");
            }
            catch (Exception error) when (!ct.IsCancellationRequested &&
                error is IOException or InvalidDataException or HttpRequestException or OperationCanceledException)
            {
                observe("RELAY_REFERENCE_APPLICATION_RECONCILIATION_UNAVAILABLE");
            }
        }

        foreach (var notice in inbox.ReadPendingApplicationNotices(limit: 4))
        {
            var accepted = await reconciliation!.ReportExactEvidenceAsync(notice, ct);
            if (!inbox.ConfirmCloudApplicationNotice(accepted))
                throw new InvalidDataException("The application receipt acknowledgement is outside the recorded evidence.");
        }
    }
}

internal interface IReferenceApplicationReconciliation
{
    Task<byte[]?> ReadExactEvidenceAsync(RelayDurableHandoffV2 handoff, CancellationToken ct);
    Task<RelayCloudApplicationAcceptanceV2> ReportExactEvidenceAsync(RelayApplicationNotice notice, CancellationToken ct);
}
