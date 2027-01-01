using System.Buffers;
using Amazon.Runtime;
using DeviceConnect.Contracts;
using Npgsql;

namespace DeviceConnect.Artifacts;

public sealed class ArtifactIngress(ArtifactIngressStore store, IArtifactObjectStore objects) : IDisposable
{
    private readonly SemaphoreSlim writes = new(8, 8);
    private readonly SemaphoreSlim assemblies = new(2, 2);

    public Task<ArtifactOutcome<ArtifactUploadV2>> InitializeAsync(string gateway, ArtifactInitV2 request, CancellationToken cancellationToken) =>
        store.InitializeAsync(gateway, request, cancellationToken);

    public Task<ArtifactOutcome<ArtifactUploadV2>> StatusAsync(string gateway, Guid upload, CancellationToken cancellationToken) =>
        store.StatusAsync(gateway, upload, cancellationToken);

    public Task<ArtifactOutcome<ArtifactReceiptV2>> ReceiptAsync(string gateway, Guid rawId, CancellationToken cancellationToken) =>
        store.ReceiptAsync(gateway, rawId, cancellationToken);

    public Task<ArtifactOutcome<object>> AbortAsync(string gateway, Guid upload, CancellationToken cancellationToken) =>
        store.AbortAsync(gateway, upload, cancellationToken);

    public async Task<ArtifactOutcome<object>> StagePartAsync(
        string gateway, Guid upload, ArtifactPartV2 declaration, Stream body, CancellationToken cancellationToken)
    {
        if (!declaration.IsValid())
        {
            return ArtifactIngressStore.Error<object>(400, "INVALID_PART_METADATA");
        }

        if (!await writes.WaitAsync(0, cancellationToken))
        {
            return ArtifactIngressStore.Error<object>(429, "ARTIFACT_WRITE_BUSY");
        }

        try
        {
            var permitted = await store.ReservePartAsync(gateway, upload, declaration, cancellationToken);
            if (permitted.Value is not { } part)
            {
                return ArtifactIngressStore.Error<object>(permitted.Status, permitted.Code);
            }

            // Read one extra byte so an input after the declared boundary is never accepted.
            var buffer = ArrayPool<byte>.Shared.Rent(declaration.ByteLength + 1);
            byte[] exact;
            try
            {
                var received = await body.ReadAtLeastAsync(buffer.AsMemory(0, declaration.ByteLength + 1),
                    declaration.ByteLength + 1, throwOnEndOfStream: false, cancellationToken);
                if (received != declaration.ByteLength || WireJson.Sha256(buffer.AsSpan(0, received)) != declaration.PartSha256)
                {
                    return ArtifactIngressStore.Error<object>(422, "PART_DIGEST_OR_LENGTH_MISMATCH");
                }

                exact = buffer.AsSpan(0, received).ToArray();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }

            try
            {
                if (part.Version is not null)
                {
                    return new ArtifactOutcome<object>(204, "PART_ALREADY_STAGED");
                }

                using var bound = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                bound.CancelAfter(TimeSpan.FromSeconds(30));
                var staged = await objects.StagePartAsync(
                    ArtifactObjectKeys.Part(part.Upload, declaration.PartNumber, declaration.PartSha256),
                    exact, declaration.PartSha256, bound.Token);
                return await store.StorePartAsync(gateway, part, staged, cancellationToken);
            }
            catch (ArtifactObjectIntegrityException)
            {
                return ArtifactIngressStore.Error<object>(422, "ARTIFACT_INTEGRITY_MISMATCH");
            }
            catch (Exception error) when (error is AmazonClientException or AmazonServiceException or IOException or HttpRequestException ||
                (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                return ArtifactIngressStore.Error<object>(503, "ARTIFACT_STORAGE_UNAVAILABLE");
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(exact);
            }
        }
        finally
        {
            writes.Release();
        }
    }

    public async Task<ArtifactOutcome<ArtifactReceiptV2>> CompleteAsync(
        string gateway, Guid upload, ArtifactCompleteV2 manifest, CancellationToken cancellationToken)
    {
        if (!manifest.IsValid())
        {
            return ArtifactIngressStore.Error<ArtifactReceiptV2>(400, "INVALID_PART_MANIFEST");
        }

        if (!await assemblies.WaitAsync(0, cancellationToken))
        {
            return ArtifactIngressStore.Error<ArtifactReceiptV2>(429, "ARTIFACT_COMPLETION_BUSY");
        }

        try
        {
            var permitted = await store.ClaimCompletionAsync(gateway, upload, manifest, cancellationToken);
            if (permitted.Value is { Receipt: { } receipt })
            {
                return new ArtifactOutcome<ArtifactReceiptV2>(200, "DURABLE_RECEIVED", receipt);
            }

            if (permitted.Value is not { Ticket: { } claim })
            {
                return ArtifactIngressStore.Error<ArtifactReceiptV2>(permitted.Status, permitted.Code);
            }

            using var bound = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            bound.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                var parts = claim.Parts.Select(part => new ArtifactObjectVersion(
                    ArtifactObjectKeys.Part(claim.Upload, part.Part.PartNumber, part.Part.PartSha256),
                    part.Version!, part.Part.ByteLength)).ToArray();
                var assembled = await objects.AssembleAsync(ArtifactObjectKeys.Final(claim.Upload), parts,
                    claim.Upload.Envelope.ByteLength, bound.Token);
                await ArtifactIntegrity.VerifyAsync(objects, assembled, claim.Upload.Envelope.ArtifactSha256,
                    claim.Upload.Envelope.MediaType, bound.Token);
                // The object-side marker protects verified bytes even if PostgreSQL is later restored behind this commit.
                await objects.ProtectCandidateAsync(assembled, bound.Token);
                return await store.CommitAsync(gateway, claim, assembled, bound.Token);
            }
            catch (ArtifactObjectIntegrityException)
            {
                await ReleaseAsync(gateway, claim);
                return ArtifactIngressStore.Error<ArtifactReceiptV2>(422, "ARTIFACT_INTEGRITY_MISMATCH");
            }
            catch (Exception error) when (error is AmazonClientException or AmazonServiceException or IOException or NpgsqlException or HttpRequestException ||
                (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                await ReleaseAsync(gateway, claim);
                return ArtifactIngressStore.Error<ArtifactReceiptV2>(503, "ARTIFACT_STORAGE_UNAVAILABLE");
            }
        }
        finally
        {
            assemblies.Release();
        }
    }

    private async Task ReleaseAsync(string gateway, CompletionTicket claim)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try
        {
            await store.ReleaseCompletionAsync(gateway, claim, deadline.Token);
        }
        catch (Exception failure) when (failure is NpgsqlException or OperationCanceledException or
            DeviceConnect.Infrastructure.Postgres.InvalidGatewayException)
        {
            // The persisted fenced lease is still authoritative and will expire.
        }
    }

    public void Dispose()
    {
        writes.Dispose();
        assemblies.Dispose();
    }
}
