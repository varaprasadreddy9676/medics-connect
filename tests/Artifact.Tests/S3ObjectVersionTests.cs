using System.Net;
using System.Text;
using Amazon.Runtime;
using Amazon.S3;
using DeviceConnect.Artifacts;
using DeviceConnect.Contracts;
using Xunit;

namespace DeviceConnect.Artifact.Tests;

public sealed class S3ObjectVersionTests
{
    private const string ObjectKey = "retention/evidence/synthetic";
    private const string ObjectVersion = "synthetic-version-1";

    [Theory]
    [InlineData("exact original bytes", ObjectVersion, true)]
    [InlineData("wrong original bytes", ObjectVersion, false)]
    [InlineData("exact original bytes", "synthetic-version-2", false)]
    public async Task ExistingEncryptedObjectUsesOriginalDigestAndVersionDespiteOpaqueEntityTag(
        string returnedBody, string returnedVersion, bool accepted)
    {
        var original = "exact original bytes"u8.ToArray();
        using var client = S3ArtifactObjectStore.CreateReferenceClient(new Uri("https://127.0.0.1:9443/"),
            IPAddress.Loopback, "unused-by-synthetic-http-factory", "synthetic-key", "synthetic-secret");
        var backend = new VersionBackend(Encoding.UTF8.GetBytes(returnedBody), returnedVersion);
        Assert.IsType<AmazonS3Config>(client.Config).HttpClientFactory = new LocalFactory(backend);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var objects = new S3ArtifactObjectStore(client, "dc-artifact-smoke");

        Task<ArtifactObjectVersion> Reconcile() =>
            objects.StagePartAsync(ObjectKey, original, WireJson.Sha256(original), cancellation.Token);

        if (accepted)
            Assert.Equal(new ArtifactObjectVersion(ObjectKey, ObjectVersion, original.Length), await Reconcile());
        else
            await Assert.ThrowsAsync<ArtifactObjectIntegrityException>(Reconcile);
        Assert.Equal(1, backend.ReadCount);
    }

    private sealed class LocalFactory(VersionBackend backend) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig clientConfig) => new(backend, disposeHandler: false);
    }

    private sealed class VersionBackend(byte[] bytes, string actualVersion) : HttpMessageHandler
    {
        public int ReadCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("127.0.0.1", request.RequestUri!.Host);
            if (request.Method == HttpMethod.Put)
            {
                Assert.Equal("*", Assert.Single(request.Headers.GetValues("If-None-Match")));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.PreconditionFailed)
                {
                    Content = new StringContent("<Error><Code>PreconditionFailed</Code></Error>", Encoding.UTF8, "application/xml"),
                });
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK);
            if (request.Method == HttpMethod.Head)
            {
                response.Content = new ByteArrayContent([]);
                response.Content.Headers.ContentLength = bytes.Length;
                response.Headers.Add("x-amz-version-id", ObjectVersion);
            }
            else
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                var query = System.Web.HttpUtility.ParseQueryString(request.RequestUri.Query);
                Assert.Equal(ObjectVersion, Assert.Single(query.GetValues("versionId") ?? []));
                ReadCount++;
                response.Content = new ByteArrayContent(bytes);
                response.Headers.Add("x-amz-version-id", actualVersion);
            }

            response.Headers.Add("x-amz-server-side-encryption", "AES256");
            response.Headers.ETag = new("\"88f027dce78ee47f52cfe7d793efd4f2\"");
            return Task.FromResult(response);
        }
    }
}
