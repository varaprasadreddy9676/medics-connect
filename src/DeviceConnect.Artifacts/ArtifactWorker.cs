using System.Net.Sockets;
using Amazon.Runtime;

namespace DeviceConnect.Artifacts;

public sealed class ArtifactWorker(
    ArtifactMaintenanceStore store, IArtifactObjectStore objects, IArtifactScanner scanner, Guid workerId)
{
    public async Task<bool> ScanOneAsync(ArtifactSite site, CancellationToken cancellationToken)
    {
        if (await store.ClaimScanAsync(site, cancellationToken) is not { } lease)
        {
            return false;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        ArtifactScanDecision verdict;
        try
        {
            await ArtifactIntegrity.VerifyAsync(objects, lease.Version, lease.Sha256, lease.MediaType, deadline.Token);
            using var contents = await objects.OpenAsync(lease.Version, deadline.Token);
            verdict = await scanner.ScanAsync(contents.Contents, lease.Version.ByteLength, deadline.Token);
        }
        catch (ArtifactObjectIntegrityException)
        {
            verdict = ArtifactScanDecision.IntegrityFailure;
        }
        catch (ArtifactObjectMissingException)
        {
            verdict = ArtifactScanDecision.MissingObject;
        }
        catch (Exception error) when (error is AmazonClientException or AmazonServiceException or IOException or SocketException or HttpRequestException ||
            (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            verdict = ArtifactScanDecision.TemporarilyUnavailable;
        }

        await store.FinishScanAsync(lease, verdict, workerId, cancellationToken);
        return true;
    }

    public async Task<bool> CleanupOneAsync(ArtifactSite site, CancellationToken cancellationToken)
    {
        var expired = await store.ExpireNextAsync(site, cancellationToken);
        if (await store.ClaimCleanupAsync(site, cancellationToken) is not { } cleanup)
        {
            return expired;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        foreach (var part in cleanup.Parts)
        {
            var key = ArtifactObjectKeys.Part(cleanup.Upload, part.Part.PartNumber, part.Part.PartSha256);
            await objects.DeleteStageAsync(key, deadline.Token);
        }

        var finalKey = ArtifactObjectKeys.Final(cleanup.Upload);
        var protectedOrphan = cleanup.FinalUnreferenced && await objects.IsProtectedCandidateAsync(finalKey, deadline.Token);
        if (cleanup.FinalUnreferenced && !protectedOrphan)
        {
            await objects.DeleteStageAsync(finalKey, deadline.Token);
        }

        await store.FinishCleanupAsync(cleanup, protectedOrphan, cancellationToken);
        return true;
    }

    // Reconcile one explicitly scoped raw ID following restore. Successful checks never promote a scan hold.
    public async Task<ArtifactVerification> ReconcileAsync(ArtifactSite site, Guid rawId, CancellationToken cancellationToken)
    {
        if (await store.ReadForReconciliationAsync(site, rawId, cancellationToken) is not { } artifact)
        {
            return new ArtifactVerification(rawId, false, "ARTIFACT_REFERENCE_INCOMPLETE");
        }

        string code;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        try
        {
            await ArtifactIntegrity.VerifyAsync(objects, artifact.Version, artifact.Sha256, artifact.MediaType, deadline.Token);
            code = "ARTIFACT_RECONCILED";
        }
        catch (ArtifactObjectMissingException)
        {
            code = "ARTIFACT_OBJECT_MISSING";
        }
        catch (ArtifactObjectIntegrityException)
        {
            code = "ARTIFACT_INTEGRITY_MISMATCH";
        }
        catch (Exception error) when (error is AmazonClientException or AmazonServiceException or IOException or HttpRequestException ||
            (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return new ArtifactVerification(rawId, false, "ARTIFACT_RECONCILIATION_UNAVAILABLE");
        }

        await store.RecordReconciliationAsync(site, rawId, workerId, code, cancellationToken);
        return new ArtifactVerification(rawId, code == "ARTIFACT_RECONCILED", code);
    }
}
