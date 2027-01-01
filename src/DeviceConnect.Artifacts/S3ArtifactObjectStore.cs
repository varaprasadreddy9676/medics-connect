using System.Net;
using System.Text;
using DeviceConnect.Contracts;
using Amazon;
using Amazon.Runtime;
using Amazon.Runtime.Internal;
using Amazon.S3;
using Amazon.S3.Internal;
using Amazon.S3.Model;
using DeviceConnect.Delivery.Core;

namespace DeviceConnect.Artifacts;

public sealed class S3ArtifactObjectStore(IAmazonS3 s3, string bucket) : IArtifactObjectStore
{
    public static AmazonS3Client CreateReferenceClient(
        Uri endpoint, IPAddress approvedAddress, string caPath, string accessKey, string secretKey)
    {
        if (string.IsNullOrWhiteSpace(accessKey) || string.IsNullOrWhiteSpace(secretKey))
        {
            throw new ArgumentException("The approved object storage credential is required.");
        }

        return new ReferenceS3Client(new BasicAWSCredentials(accessKey, secretKey), new AmazonS3Config
        {
            ServiceURL = endpoint.AbsoluteUri,
            AuthenticationRegion = RegionEndpoint.USEast1.SystemName,
            ForcePathStyle = true,
            MaxErrorRetry = 1,
            Timeout = TimeSpan.FromSeconds(25),
            HttpClientFactory = new PrivateHttpFactory(endpoint, approvedAddress, caPath),
        });
    }

    public async Task<ArtifactObjectVersion> StagePartAsync(
        string objectKey, byte[] exactBytes, string sha256, CancellationToken cancellationToken)
    {
        using var content = new MemoryStream(exactBytes, writable: false);
        try
        {
            var response = await s3.PutObjectAsync(new PutObjectRequest
            {
                BucketName = bucket,
                Key = objectKey,
                InputStream = content,
                AutoCloseStream = false,
                IfNoneMatch = "*",
                ChecksumSHA256 = Convert.ToBase64String(Convert.FromHexString(sha256)),
                ServerSideEncryptionMethod = ServerSideEncryptionMethod.AES256,
                ContentType = "application/octet-stream",
            }, cancellationToken);
            return await RequireHeadAsync(objectKey, response.VersionId, exactBytes.LongLength, cancellationToken);
        }
        catch (AmazonS3Exception exception) when (exception.StatusCode == HttpStatusCode.PreconditionFailed)
        {
            var existing = await RequireHeadAsync(objectKey, null, exactBytes.LongLength, cancellationToken);
            await ArtifactIntegrity.VerifyAsync(this, existing, sha256, "application/octet-stream", cancellationToken);
            return existing;
        }
    }

    public async Task<ArtifactObjectVersion> AssembleAsync(
        string objectKey, IReadOnlyList<ArtifactObjectVersion> parts, long byteLength, CancellationToken cancellationToken)
    {
        if (await HeadAsync(objectKey, null, cancellationToken) is { } alreadyAssembled)
        {
            return CheckHead(alreadyAssembled, byteLength);
        }

        var created = await s3.InitiateMultipartUploadAsync(new InitiateMultipartUploadRequest
        {
            BucketName = bucket,
            Key = objectKey,
            ContentType = "application/octet-stream",
            ServerSideEncryptionMethod = ServerSideEncryptionMethod.AES256,
        }, cancellationToken);
        if (string.IsNullOrWhiteSpace(created.UploadId))
        {
            throw new ArtifactObjectIntegrityException();
        }

        var uploadId = created.UploadId;
        var finished = false;
        try
        {
            var tags = new List<PartETag>(parts.Count);
            for (var index = 0; index < parts.Count; index++)
            {
                var part = parts[index];
                var copied = await s3.CopyPartAsync(new CopyPartRequest
                {
                    SourceBucket = bucket, SourceKey = part.Key, SourceVersionId = part.Version,
                    DestinationBucket = bucket, DestinationKey = objectKey, UploadId = uploadId,
                    PartNumber = index + 1,
                }, cancellationToken);
                if (string.IsNullOrWhiteSpace(copied.ETag))
                {
                    throw new ArtifactObjectIntegrityException();
                }

                tags.Add(new PartETag(index + 1, copied.ETag));
            }

            try
            {
                var result = await s3.CompleteMultipartUploadAsync(new CompleteMultipartUploadRequest
                {
                    BucketName = bucket, Key = objectKey, UploadId = uploadId, PartETags = tags,
                    IfNoneMatch = "*",
                }, cancellationToken);
                finished = true;
                return await RequireHeadAsync(objectKey, result.VersionId, byteLength, cancellationToken);
            }
            catch (AmazonS3Exception exception) when (exception.StatusCode == HttpStatusCode.PreconditionFailed)
            {
                return await RequireHeadAsync(objectKey, null, byteLength, cancellationToken);
            }
        }
        finally
        {
            if (!finished)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                try
                {
                    await AbortMultipartAsync(objectKey, uploadId, cleanup.Token);
                }
                catch (Exception exception) when (exception is AmazonS3Exception or OperationCanceledException or HttpRequestException)
                {
                    // The scoped staging collector can recover an abandoned backend upload.
                }
            }
        }
    }

    public async Task<ArtifactObjectRead> OpenAsync(ArtifactObjectVersion version, CancellationToken cancellationToken)
    {
        GetObjectResponse response;
        try
        {
            response = await s3.GetObjectAsync(new GetObjectRequest
            {
                BucketName = bucket, Key = version.Key, VersionId = version.Version,
            }, cancellationToken);
        }
        catch (AmazonS3Exception exception) when (IsMissing(exception))
        {
            throw new ArtifactObjectMissingException();
        }

        if (response.VersionId != version.Version || response.Headers.ContentLength != version.ByteLength ||
            response.ServerSideEncryptionMethod != ServerSideEncryptionMethod.AES256)
        {
            response.Dispose();
            throw new ArtifactObjectIntegrityException();
        }

        return new ArtifactObjectRead(response.ResponseStream, response);
    }

    public async Task ProtectCandidateAsync(ArtifactObjectVersion verifiedVersion, CancellationToken cancellationToken)
    {
        var marker = Encoding.UTF8.GetBytes(FormattableString.Invariant(
            $"dc-artifact-retention-v2\n{verifiedVersion.Key}\n{verifiedVersion.Version}\n{verifiedVersion.ByteLength}"));
        await StagePartAsync(MarkerKey(verifiedVersion.Key), marker, WireJson.Sha256(marker), cancellationToken);
    }

    public async Task<bool> IsProtectedCandidateAsync(string exactFinalKey, CancellationToken cancellationToken) =>
        await HeadAsync(MarkerKey(exactFinalKey), null, cancellationToken) is not null;

    private static string MarkerKey(string finalKey) => $"retention/{finalKey}";

    public async Task DeleteStageAsync(string exactKey, CancellationToken cancellationToken)
    {
        var assembled = exactKey.StartsWith("evidence/", StringComparison.Ordinal);
        if (!assembled && !exactKey.StartsWith("stage/", StringComparison.Ordinal))
        {
            throw new ArgumentException("Only exact artifact stage keys may be removed.");
        }

        if (assembled && await IsProtectedCandidateAsync(exactKey, cancellationToken))
        {
            throw new ArtifactObjectIntegrityException();
        }

        var multipart = await s3.ListMultipartUploadsAsync(new ListMultipartUploadsRequest
        {
            BucketName = bucket, Prefix = exactKey, MaxUploads = 1000,
        }, cancellationToken);
        if (multipart.IsTruncated == true)
        {
            throw new ArtifactObjectIntegrityException();
        }

        foreach (var pending in multipart.MultipartUploads ?? [])
        {
            if (pending.Key == exactKey && !string.IsNullOrWhiteSpace(pending.UploadId))
            {
                await AbortMultipartAsync(exactKey, pending.UploadId, cancellationToken);
            }
        }

        var versions = await s3.ListVersionsAsync(new ListVersionsRequest
        {
            BucketName = bucket, Prefix = exactKey, MaxKeys = 1000,
        }, cancellationToken);
        if (versions.IsTruncated == true)
        {
            throw new ArtifactObjectIntegrityException();
        }

        foreach (var version in versions.Versions ?? [])
        {
            if (version.Key == exactKey)
            {
                if (string.IsNullOrWhiteSpace(version.VersionId) || version.VersionId == "null")
                {
                    throw new ArtifactObjectIntegrityException();
                }

                await s3.DeleteObjectAsync(new DeleteObjectRequest
                {
                    BucketName = bucket, Key = exactKey, VersionId = version.VersionId,
                }, cancellationToken);
            }
        }
    }

    private async Task<ArtifactObjectVersion> RequireHeadAsync(
        string key, string? version, long expectedLength, CancellationToken cancellationToken) =>
        CheckHead(await HeadAsync(key, version, cancellationToken) ?? throw new ArtifactObjectMissingException(), expectedLength);

    private async Task<ArtifactObjectVersion?> HeadAsync(string key, string? version, CancellationToken cancellationToken)
    {
        try
        {
            var head = await s3.GetObjectMetadataAsync(new GetObjectMetadataRequest
            {
                BucketName = bucket, Key = key, VersionId = version,
            }, cancellationToken);
            if (head.VersionId is not { Length: > 0 and <= 1024 } actualVersion || actualVersion == "null" ||
                (version is not null && actualVersion != version) ||
                head.ServerSideEncryptionMethod != ServerSideEncryptionMethod.AES256)
            {
                throw new ArtifactObjectIntegrityException();
            }

            return new ArtifactObjectVersion(key, actualVersion, head.Headers.ContentLength);
        }
        catch (AmazonS3Exception exception) when (IsMissing(exception))
        {
            return null;
        }
    }

    private static ArtifactObjectVersion CheckHead(ArtifactObjectVersion version, long expectedLength) =>
        version.ByteLength == expectedLength ? version : throw new ArtifactObjectIntegrityException();

    private async Task AbortMultipartAsync(string key, string uploadId, CancellationToken cancellationToken)
    {
        try
        {
            await s3.AbortMultipartUploadAsync(new AbortMultipartUploadRequest
            {
                BucketName = bucket, Key = key, UploadId = uploadId,
            }, cancellationToken);
        }
        catch (AmazonS3Exception exception) when (IsMissing(exception))
        {
        }
    }

    private static bool IsMissing(AmazonS3Exception exception) =>
        exception.StatusCode == HttpStatusCode.NotFound || exception.ErrorCode is "NoSuchKey" or "NoSuchVersion" or "NoSuchUpload";

    private sealed class ReferenceS3Client(AWSCredentials credentials, AmazonS3Config config) : AmazonS3Client(credentials, config)
    {
        protected override void CustomizeRuntimePipeline(RuntimePipeline pipeline)
        {
            base.CustomizeRuntimePipeline(pipeline);
            pipeline.ReplaceHandler<AmazonS3ResponseHandler>(new EncryptedVersionResponseHandler());
        }
    }

    private sealed class EncryptedVersionResponseHandler : AmazonS3ResponseHandler
    {
        protected override void PostInvoke(IExecutionContext executionContext)
        {
            if (executionContext.RequestContext.Request.OriginalRequest is not GetObjectRequest { VersionId: { Length: > 0 } requested } ||
                requested == "null" || executionContext.ResponseContext.Response is not GetObjectResponse response ||
                response.VersionId != requested || response.ServerSideEncryptionMethod != ServerSideEncryptionMethod.AES256)
            {
                base.PostInvoke(executionContext);
                return;
            }

            // RustFS can return an opaque ETag for SSE-S3. The AWS handler otherwise assumes
            // a non-multipart ETag is a plaintext MD5. Preserve the ETag for callers and leave
            // the SDK's explicit checksum pipeline active. ArtifactIntegrity checks original SHA-256.
            var opaqueETag = response.ETag;
            response.ETag = null;
            try
            {
                base.PostInvoke(executionContext);
            }
            finally
            {
                response.ETag = opaqueETag;
            }
        }
    }

    private sealed class PrivateHttpFactory(Uri endpoint, IPAddress address, string ca) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig clientConfig) => PinnedHttps.Create(endpoint, address, ca);
    }
}
