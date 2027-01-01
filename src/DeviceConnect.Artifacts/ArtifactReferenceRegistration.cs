using System.Net;
using System.Security.Cryptography;
using System.Text;
using Amazon.S3;
using DeviceConnect.Delivery.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace DeviceConnect.Artifacts;

public static class ArtifactReferenceRegistration
{
    public static IServiceCollection AddReferenceArtifactIngress(this IServiceCollection services, IConfiguration configuration)
    {
        AddReferenceObjectStore(services, configuration);
        services.AddSingleton<ArtifactIngressStore>();
        services.AddSingleton<ArtifactIngress>();
        return services;
    }

    public static IServiceCollection AddReferenceArtifactAttachments(this IServiceCollection services, IConfiguration configuration)
    {
        AddReferenceObjectStore(services, configuration);
        services.AddSingleton<ArtifactAttachmentService>();
        return services;
    }

    public static IServiceCollection AddReferenceObjectStore(this IServiceCollection services, IConfiguration configuration)
    {
        string Required(string key) => configuration[key] is { Length: > 0 } value ? value :
            throw new InvalidOperationException($"Missing configured reference object storage setting {key}.");

        var endpoint = new Uri(Required("DC_ARTIFACT_S3_ORIGIN"), UriKind.Absolute);
        var address = IPAddress.Parse(Required("DC_ARTIFACT_S3_IP"));
        var root = Required("DC_ARTIFACT_S3_ROOT");
        var bucket = Required("DC_ARTIFACT_S3_BUCKET");
        if (!PinnedHttps.IsOrigin(endpoint) || !PinnedHttps.IsApprovedSyntheticIp(address) ||
            bucket.Length is < 3 or > 63 || bucket[0] == '-' || bucket[^1] == '-' ||
            !bucket.All(value => value is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))
        {
            throw new InvalidOperationException("The reference object storage endpoint or private bucket is invalid.");
        }

        services.AddSingleton<IAmazonS3>(_ => S3ArtifactObjectStore.CreateReferenceClient(endpoint, address, root,
            ReadSecret(Required("DC_ARTIFACT_S3_ACCESS_FILE")), ReadSecret(Required("DC_ARTIFACT_S3_SECRET_FILE"))));
        services.AddSingleton<IArtifactObjectStore>(provider => new S3ArtifactObjectStore(provider.GetRequiredService<IAmazonS3>(), bucket));
        return services;
    }

    private static string ReadSecret(string path)
    {
        var bytes = ProtectedSecret.Read(path, 2048);
        try
        {
            return new UTF8Encoding(false, true).GetString(bytes).TrimEnd('\n', '\r');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
